package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// PILOT-RUN-TAILS-1 item 1 (#5356): the documented Compose restore runs the
// one-off `backend ./keyorix-server admin restore` on a wiped host. A one-off
// run skips server/entrypoint.sh's secure-files init, so the metrics token file
// the shipped config names (server.http.metrics_token_file) does not exist yet,
// and restore refused to start on the missing file although it never serves
// /metrics. An absent token file must not block restore; a present one with
// unsafe permissions must still be refused.

// writeMetricsTokenRestoreConfig is writeBackupRestoreTestConfig plus a
// metrics_token_file on both listeners (the shape keyorix.docker.yaml ships).
func writeMetricsTokenRestoreConfig(t *testing.T, dir, dbPath, tokenPath string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	content := fmt.Sprintf(`server:
  http:
    enabled: true
    metrics_token_file: %[2]s
  grpc:
    enabled: false
    metrics_token_file: %[2]s
storage:
  type: local
  database:
    path: %[1]s
  encryption:
    enabled: true
    dek_path: dek.key
    salt_path: kek.salt
`, dbPath, tokenPath)
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0o600))
	return cfgPath
}

func TestAdminRestore_WipedHostWithoutMetricsTokenFile(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	require.NoError(t, encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, srcDir).Initialize("test-passphrase-1234"))
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	serveFirstAuditTick(t, srcCfg)

	archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = archivePath
	require.NoError(t, runAdminBackup(nil, nil))

	// The wiped host: empty data dir, the config in place, the token file absent.
	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	tokenPath := filepath.Join(dstDir, "tls", "metrics_token")
	configPathFlag = writeMetricsTokenRestoreConfig(t, dstDir, filepath.Join(dstDir, "secrets.db"), tokenPath)
	restoreInput = archivePath
	restoreOverwriteExisting = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.NoError(t, err, "restore must not need the metrics token file; output:\n%s", out)
	require.Contains(t, out, "verify-audit on the restored database: VALID")
	_, statErr := os.Stat(tokenPath)
	require.ErrorIs(t, statErr, os.ErrNotExist, "restore must not create the token file")
}
