package kit_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/coretests/kit"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// directMigrated is the pre-template shape of MigratedSQLite: the production
// migration run on the world's own connection. It is the reference the template
// copy is compared against.
func directMigrated(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, kxstorage.MigrateExisting(db))
	return db
}

func templateWorld(t testing.TB) *gorm.DB {
	t.Helper()
	return kit.MigratedSQLite(t, sqlite.Open(":memory:")).DB()
}

// schemaRows lists every schema object (tables, indexes, triggers, views) with
// its DDL, ordered, so two databases can be compared object for object.
func schemaRows(t testing.TB, db *gorm.DB) []string {
	t.Helper()
	var rows []string
	require.NoError(t, db.Raw(
		"SELECT type || '|' || name || '|' || tbl_name || '|' || COALESCE(sql, '') FROM sqlite_master ORDER BY type, name",
	).Scan(&rows).Error)
	return rows
}

// rowCounts returns "table=count" for every user table: the migration seeds
// rows (roles, settings), and a copy must carry exactly those.
func rowCounts(t testing.TB, db *gorm.DB) []string {
	t.Helper()
	var tables []string
	require.NoError(t, db.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
	).Scan(&tables).Error)
	out := make([]string, 0, len(tables))
	for _, tbl := range tables {
		var n int64
		require.NoError(t, db.Raw(fmt.Sprintf(`SELECT COUNT(*) FROM "%s"`, tbl)).Scan(&n).Error)
		out = append(out, fmt.Sprintf("%s=%d", tbl, n))
	}
	return out
}

// TestMigratedSQLite_CopyMatchesDirectMigration: the template copy must be
// indistinguishable from running the production migration on the world itself:
// same objects and DDL, same seeded rows, same connection pragmas.
func TestMigratedSQLite_CopyMatchesDirectMigration(t *testing.T) {
	direct := directMigrated(t)
	copyDB := templateWorld(t)

	require.Equal(t, schemaRows(t, direct), schemaRows(t, copyDB), "schema objects and DDL")
	require.Equal(t, rowCounts(t, direct), rowCounts(t, copyDB), "seeded rows")

	for _, pragma := range []string{"foreign_keys", "journal_mode", "user_version", "application_id", "page_size", "encoding", "recursive_triggers"} {
		var want, got string
		require.NoError(t, direct.Raw("PRAGMA "+pragma).Scan(&want).Error)
		require.NoError(t, copyDB.Raw("PRAGMA "+pragma).Scan(&got).Error)
		require.Equal(t, want, got, "PRAGMA %s", pragma)
	}

	var integrity string
	require.NoError(t, copyDB.Raw("PRAGMA integrity_check").Scan(&integrity).Error)
	require.Equal(t, "ok", integrity)
}

// TestMigratedSQLite_WorldsDoNotShareState is the leak check for the template:
// a row written (and a table created) in one world must be invisible to a world
// built before it, beside it and after it, and must not change what the next
// world starts from.
func TestMigratedSQLite_WorldsDoNotShareState(t *testing.T) {
	before := templateWorld(t)
	a := templateWorld(t)
	beside := templateWorld(t)
	pristine := rowCounts(t, before)

	require.NoError(t, a.Exec("CREATE TABLE leak_marker (id INTEGER)").Error)
	require.NoError(t, a.Exec("INSERT INTO leak_marker (id) VALUES (1)").Error)
	require.NoError(t, a.Exec("DELETE FROM roles").Error)
	require.NotEqual(t, pristine, rowCounts(t, a), "the write in world a must be visible to a, or this test proves nothing")

	after := templateWorld(t)
	for name, db := range map[string]*gorm.DB{"before": before, "beside": beside, "after": after} {
		require.Equal(t, pristine, rowCounts(t, db), "world %s", name)
		var n int64
		require.NoError(t, db.Raw("SELECT COUNT(*) FROM sqlite_master WHERE name = 'leak_marker'").Scan(&n).Error)
		require.Zero(t, n, "world %s sees a table created in world a", name)
	}
}

// TestMigratedSQLite_ParallelWorlds builds worlds concurrently, the way
// t.Parallel tests do, and writes a distinct row into each.
func TestMigratedSQLite_ParallelWorlds(t *testing.T) {
	for i := range 8 {
		t.Run(fmt.Sprintf("w%d", i), func(t *testing.T) {
			t.Parallel()
			st := kit.MigratedSQLite(t, sqlite.Open(":memory:"))
			require.IsType(t, &store.LocalStorage{}, st)
			db := st.DB()
			require.NoError(t, db.Exec("CREATE TABLE par_marker (id INTEGER)").Error)
			require.NoError(t, db.Exec("INSERT INTO par_marker (id) VALUES (?)", i).Error)
			var ids []int
			require.NoError(t, db.Raw("SELECT id FROM par_marker").Scan(&ids).Error)
			require.Equal(t, []int{i}, ids)
		})
	}
}

func BenchmarkWorld_TemplateCopy(b *testing.B) {
	for b.Loop() {
		kit.MigratedSQLite(b, sqlite.Open(":memory:"))
	}
}

func BenchmarkWorld_DirectMigration(b *testing.B) {
	for b.Loop() {
		db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		require.NoError(b, err)
		sqlDB, err := db.DB()
		require.NoError(b, err)
		sqlDB.SetMaxOpenConns(1)
		require.NoError(b, kxstorage.MigrateExisting(db))
		_ = sqlDB.Close()
	}
}
