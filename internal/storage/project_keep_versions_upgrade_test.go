package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestProjectKeepVersions_UpgradeAddsTheColumn: an install that predates
// projects.keep_versions (INFOSEC-VERSION-RETENTION-1, schema epoch 20) and holds
// projects gains the column on its next boot, every existing project reads NULL
// (follow secrets.keep_versions: keep every version unless the server sets a limit),
// a value written after the upgrade is stored, and a second boot changes nothing.
func TestProjectKeepVersions_UpgradeAddsTheColumn(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "keepversions.db"))
	require.NoError(t, err)
	runProjectKeepVersionsUpgrade(t, db)
}

// TestProjectKeepVersions_UpgradeAddsTheColumn_Postgres is the PostgreSQL twin.
// Skips without KEYORIX_TEST_PG_DSN.
func TestProjectKeepVersions_UpgradeAddsTheColumn_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	runProjectKeepVersionsUpgrade(t, pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t))))
}

func runProjectKeepVersionsUpgrade(t *testing.T, db *gorm.DB) {
	t.Helper()
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db), "initial fresh migration")
	require.True(t, columnExists(db, "projects", "keep_versions"), "premise: a fresh install has the column")

	require.NoError(t, db.Exec("ALTER TABLE projects DROP COLUMN keep_versions").Error)
	require.False(t, columnExists(db, "projects", "keep_versions"))
	require.NoError(t, db.Exec("INSERT INTO projects (name, description, require_mfa, created_at, updated_at) VALUES ('legacy', '', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)").Error)

	require.NoError(t, f.migrateDatabase(db), "the upgrade must run cleanly on a database holding projects")
	require.True(t, columnExists(db, "projects", "keep_versions"))

	var legacy models.Project
	require.NoError(t, db.Where("name = ?", "legacy").First(&legacy).Error)
	assert.Nil(t, legacy.KeepVersions, "an existing project follows the server value")

	require.NoError(t, db.Model(&legacy).Update("keep_versions", 4).Error)
	require.NoError(t, f.migrateDatabase(db), "a second boot is a no-op")
	var again models.Project
	require.NoError(t, db.First(&again, legacy.ID).Error)
	require.NotNil(t, again.KeepVersions)
	assert.Equal(t, 4, *again.KeepVersions)
}
