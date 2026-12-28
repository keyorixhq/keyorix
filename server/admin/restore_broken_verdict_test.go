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

// TestAdminRestore_BrokenArchiveRefusedBeforeInstall: a backup of a database
// whose signed audit chain was edited is taken (the backup only warns), and
// the restore's verification of the archive's chain, inside the load and
// before install, says BROKEN (AUDIT D3). The restore is refused: nothing is
// installed, so the target database is never created, and the refusal names
// the verdict. Until AUDIT D3 the restore installed the archive and only then
// exited 1, the tampered database already in place.
func TestAdminRestore_BrokenArchiveRefusedBeforeInstall(t *testing.T) {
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
	require.True(t, isRestoreChainRefusal(err), "want the pre-install chain refusal, got %T: %v", err, err)
	require.Contains(t, err.Error(), "refusing to restore: the archive's audit chain is BROKEN")
	require.Contains(t, out, "verify-audit on the restored database: BROKEN")
	require.NotContains(t, out, "Restored ")

	// Nothing was installed: the target database was never created.
	_, err = os.Stat(dstDBPath)
	require.True(t, errors.Is(err, os.ErrNotExist), "a refused restore must not install a database: %v", err)
	staged, err := filepath.Glob(filepath.Join(dstDir, "*restore*"))
	require.NoError(t, err)
	require.Empty(t, staged, "no staged or journal file may be left behind")
}
