package kit_test

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/coretests/kit"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// The keyed template (MigratedSQLiteWith / WriteMigratedSQLiteFileWith) serves
// the worlds that migrate with AutoMigrate of one model set instead of
// kxstorage.MigrateExisting. These tests pin what makes that safe: a copy equals
// the direct migration, one key never serves another key's schema, the migration
// runs once per key, and no two worlds share a byte.

func migrateAllModels(db *gorm.DB) error {
	return db.AutoMigrate(kxstorage.AllModels()...)
}

func migrateSmallModels(db *gorm.DB) error {
	return db.AutoMigrate(&models.User{}, &models.Permission{})
}

func keyedAllModels(t testing.TB) *gorm.DB {
	t.Helper()
	return kit.MigratedSQLiteWith(t, sqlite.Open(":memory:"), "kit-test-all-models", migrateAllModels, &gorm.Config{})
}

func keyedSmall(t testing.TB) *gorm.DB {
	t.Helper()
	return kit.MigratedSQLiteWith(t, sqlite.Open(":memory:"), "kit-test-small", migrateSmallModels, &gorm.Config{})
}

// directAutoMigrated is the pre-template shape of a keyed world: AutoMigrate on
// the world's own connection.
func directAutoMigrated(t *testing.T, migrate func(*gorm.DB) error) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, migrate(db))
	return db
}

func TestMigratedSQLiteWith_CopyMatchesDirectMigration(t *testing.T) {
	direct := directAutoMigrated(t, migrateAllModels)
	copyDB := keyedAllModels(t)
	require.Equal(t, schemaRows(t, direct), schemaRows(t, copyDB), "schema objects and DDL")
	require.Equal(t, rowCounts(t, direct), rowCounts(t, copyDB), "seeded rows")

	var integrity string
	require.NoError(t, copyDB.Raw("PRAGMA integrity_check").Scan(&integrity).Error)
	require.Equal(t, "ok", integrity)
}

func TestMigratedSQLiteWith_KeysDoNotShareSchema(t *testing.T) {
	small := keyedSmall(t)
	all := keyedAllModels(t)
	plain := templateWorld(t) // the kxstorage.MigrateExisting key
	require.Equal(t, schemaRows(t, directAutoMigrated(t, migrateSmallModels)), schemaRows(t, small), "small key")
	require.Less(t, len(schemaRows(t, small)), len(schemaRows(t, all)), "small key must not get the all-models schema")
	require.NotEqual(t, schemaRows(t, all), schemaRows(t, plain), "AutoMigrate(AllModels) is not MigrateExisting: the keys must stay apart")
}

func TestMigratedSQLiteWith_MigratesOncePerKey(t *testing.T) {
	var runs atomic.Int32
	migrate := func(db *gorm.DB) error {
		runs.Add(1)
		return migrateSmallModels(db)
	}
	for range 6 {
		kit.MigratedSQLiteWith(t, sqlite.Open(":memory:"), "kit-test-once", migrate, &gorm.Config{})
	}
	require.EqualValues(t, 1, runs.Load(), "six worlds, one migration")
}

func TestMigratedSQLiteWith_WorldsDoNotShareState(t *testing.T) {
	before := keyedSmall(t)
	a := keyedSmall(t)
	beside := keyedSmall(t)
	pristine := rowCounts(t, before)

	require.NoError(t, a.Exec("CREATE TABLE leak_marker (id INTEGER)").Error)
	require.NoError(t, a.Exec("INSERT INTO leak_marker (id) VALUES (1)").Error)
	require.NoError(t, a.Create(&models.Permission{ID: 1, Name: "leak.perm"}).Error)
	require.NotEqual(t, pristine, rowCounts(t, a), "the write in world a must be visible to a, or this test proves nothing")

	after := keyedSmall(t)
	for name, db := range map[string]*gorm.DB{"before": before, "beside": beside, "after": after} {
		require.Equal(t, pristine, rowCounts(t, db), "world %s", name)
		var n int64
		require.NoError(t, db.Raw("SELECT COUNT(*) FROM sqlite_master WHERE name = 'leak_marker'").Scan(&n).Error)
		require.Zero(t, n, "world %s sees a table created in world a", name)
	}
}

func TestWriteMigratedSQLiteFileWith_FilesArePrivateCopies(t *testing.T) {
	dir := t.TempDir()
	p1, p2 := filepath.Join(dir, "one.db"), filepath.Join(dir, "two.db")
	kit.WriteMigratedSQLiteFileWith(t, sqlite.Open(":memory:"), "kit-test-small", migrateSmallModels, p1)
	kit.WriteMigratedSQLiteFileWith(t, sqlite.Open(":memory:"), "kit-test-small", migrateSmallModels, p2)

	open := func(p string) *gorm.DB {
		db, err := gorm.Open(sqlite.Open("file:"+p+"?_journal_mode=WAL"), &gorm.Config{})
		require.NoError(t, err)
		t.Cleanup(func() {
			if sqlDB, err := db.DB(); err == nil {
				_ = sqlDB.Close()
			}
		})
		return db
	}
	one := open(p1)
	require.NoError(t, one.Create(&models.Permission{ID: 1, Name: "only.in.one"}).Error)
	var n int64
	require.NoError(t, open(p2).Model(&models.Permission{}).Count(&n).Error)
	require.Zero(t, n, "the second file must not see the first file's row")

	// A file written for the small key is not the all-models schema.
	var tables []string
	require.NoError(t, one.Raw("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").Scan(&tables).Error)
	require.Len(t, tables, 2)
	_, err := os.Stat(p1)
	require.NoError(t, err)
}
