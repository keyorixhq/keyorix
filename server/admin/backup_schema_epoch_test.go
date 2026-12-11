package admin

// backup_schema_epoch_test.go: F1 of the keys audit. `admin backup` writes the
// tables of this binary's model registry and stamps the archive with this
// binary's schema epoch. On a database a newer binary migrated (the ADR-101
// floor lets this binary still open it) the archive silently lacked every table
// the newer schema added, and its restore reported success. It is refused now,
// before the output file exists.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAdminBackup_DatabaseSchemaNewerThanBinary_RefusedNoArchive(t *testing.T) {
	resetBackupRestoreFlags(t)
	resetBackupSeams(t)
	sqliteBackupSource(t)
	cfg, err := loadConfig()
	require.NoError(t, err)

	newer := strconv.Itoa(storage.CurrentSchemaEpoch() + 1)
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	res := db.Model(&models.SystemMetadata{}).Where("key = ?", "schema_epoch").Update("value", newer)
	require.NoError(t, res.Error)
	require.EqualValues(t, 1, res.RowsAffected, "premise: the migrated source records a schema epoch")
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	dbBefore, err := os.ReadFile(cfg.Storage.Database.Path)
	require.NoError(t, err)
	outDir := t.TempDir()
	code, stderr := runBackupCommand(t, filepath.Join(outDir, "backup.tar.gz"))

	require.NotZero(t, code, "a backup of a newer schema must fail; stderr:\n%s", stderr)
	require.Contains(t, stderr, "admin backup refused", "the backup's own copy gate, not the serve gate, refuses")
	require.Contains(t, stderr, "schema epoch "+newer)
	require.Contains(t, stderr, "newer than this binary's "+strconv.Itoa(storage.CurrentSchemaEpoch()))
	require.Contains(t, stderr, "no archive was written")
	entries, err := os.ReadDir(outDir)
	require.NoError(t, err)
	require.Empty(t, entries, "a refused backup must leave nothing in the output directory")
	dbAfter, err := os.ReadFile(cfg.Storage.Database.Path)
	require.NoError(t, err)
	require.Equal(t, dbBefore, dbAfter, "the refusal is read-only on the source database")
}
