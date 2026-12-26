package admin

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// TestAdminRestore_BrokenPostInstallVerdictExitsOneAndKeepsDatabase: a backup
// of a database whose signed audit chain was edited restores (the backup only
// warns), and the automatic verify-audit after the install says BROKEN. The
// restore then exits 1 and leaves the restored database in place for the
// operator to investigate: it is neither reported as a good restore nor rolled
// back.
func TestAdminRestore_BrokenPostInstallVerdictExitsOneAndKeepsDatabase(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	require.NoError(t, encryption.NewService(encCfg, srcDir).Initialize("test-passphrase-1234"))
	srcDBPath := filepath.Join(srcDir, "secrets.db")
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, srcDBPath)
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	serveFirstAuditTick(t, srcCfg) // signs a checkpoint over the trail

	// A database writer edits a signed row in place.
	db, err := gorm.Open(sqlite.Open(srcDBPath), &gorm.Config{})
	require.NoError(t, err)
	res := db.Exec("UPDATE audit_events SET description = ? WHERE id = 1", "forged by a database writer")
	require.NoError(t, res.Error)
	require.Equal(t, int64(1), res.RowsAffected, "precondition: audit event #1 exists")
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = archivePath
	require.NoError(t, runAdminBackup(nil, nil), "a BROKEN source chain is a warning, the backup is taken")

	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	dstDBPath := filepath.Join(dstDir, "secrets.db")
	configPathFlag = writeBackupRestoreTestConfig(t, dstDir, dstDBPath)
	restoreInput = archivePath
	restoreOverwriteExisting = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.Error(t, err, "output was:\n%s", out)
	var exit *exitCodeError
	require.True(t, errors.As(err, &exit), "want an exit-code error, got %T: %v", err, err)
	require.Equal(t, 1, exit.code)
	require.Contains(t, err.Error(), "do not trust this restore")
	require.Contains(t, out, "verify-audit on the restored database: BROKEN")
	require.NotContains(t, out, "verify-audit on the restored database: VALID")

	// The restored database stays in place, holding the archive's rows.
	_, err = os.Stat(dstDBPath)
	require.NoError(t, err, "the restored database must be kept")
	restored, err := gorm.Open(sqlite.Open(dstDBPath), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, e := restored.DB(); e == nil {
			_ = s.Close()
		}
	})
	var desc string
	require.NoError(t, restored.Raw("SELECT description FROM audit_events WHERE id = 1").Scan(&desc).Error)
	require.Equal(t, "forged by a database writer", desc, "the kept database is the restored one")
}
