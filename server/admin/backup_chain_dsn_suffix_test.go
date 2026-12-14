// backup_chain_dsn_suffix_test.go covers #5539: storage.database.path may
// carry DSN parameters ("/data/secrets.db?_pragma=..."), which the server
// cuts off before it opens the file. `admin backup`'s source-chain check and
// `admin verify-audit` on the configured database opened the whole string as
// a file name, so --require-valid-chain refused every backup of a VALID chain
// and verify-audit could not open the database at all. Not t.Parallel():
// package-level cobra flag vars and chdir.
package admin

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

func sqliteDSNSuffixChainConfig(t *testing.T) func(string) string {
	return func(dir string) string {
		return writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "secrets.db")+"?_pragma=busy_timeout(5000)")
	}
}

func TestAdminBackup_DSNSuffixPath_ValidChain_PassesRequireValidChain_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, sqliteDSNSuffixChainConfig(t), false)
	requireValidChainBackupBehaviour(t)
}

// The suffix is cut, not the check: a really broken chain is still refused.
func TestAdminBackup_DSNSuffixPath_BrokenChain_RefusesWithRequireValidChain_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, sqliteDSNSuffixChainConfig(t), true)
	requireBrokenChainBackupBehaviour(t)
}

func TestVerifyAudit_DSNSuffixPath_ConfiguredDatabase_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	resetVerifyAuditAndExportFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	chainBackupSource(t, sqliteDSNSuffixChainConfig(t), false)
	verifyAuditKeyFile = writeSourceCheckpointKeyFile(t)
	out, err := captureStdout(t, func() error { return runVerifyAudit(nil, nil) })
	require.NoError(t, err, "verify-audit on a VALID chain behind a ?_pragma path; output:\n%s", out)
	require.Contains(t, out, "VALID")

	chainBackupSource(t, sqliteDSNSuffixChainConfig(t), true)
	verifyAuditKeyFile = writeSourceCheckpointKeyFile(t)
	out, err = captureStdout(t, func() error { return runVerifyAudit(nil, nil) })
	require.Equal(t, 1, verifyAuditExitCode(t, err), "a modified row behind a ?_pragma path must still read BROKEN; output:\n%s", out)
	require.Contains(t, out, "BROKEN")
}

// writeSourceCheckpointKeyFile writes the checkpoint key of the KEK
// chainBackupSource initialised in the working directory, as
// 'admin audit export-checkpoint-key' would, and returns its path.
func writeSourceCheckpointKeyFile(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	key, _, ok := svc.AuditCheckpointKey()
	require.True(t, ok, "the KEK-derived audit checkpoint key must be available")
	path := filepath.Join(t.TempDir(), "checkpoint.key")
	require.NoError(t, os.WriteFile(path, []byte(hex.EncodeToString(key)), 0o600))
	return path
}

func TestConfiguredSQLiteDatabaseFile(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", "./secrets.db"},
		{"/data/secrets.db", "/data/secrets.db"},
		{"/data/secrets.db?_pragma=busy_timeout(5000)", "/data/secrets.db"},
		{"file:/data/secrets.db?_busy_timeout=5000", "/data/secrets.db"},
	} {
		cfg := &config.Config{}
		cfg.Storage.Database.Path = tc.raw
		got, err := configuredSQLiteDatabaseFile(cfg)
		require.NoError(t, err, tc.raw)
		require.Equal(t, tc.want, got, tc.raw)
	}
	cfg := &config.Config{}
	cfg.Storage.Database.Path = "file:x?mode=memory"
	_, err := configuredSQLiteDatabaseFile(cfg)
	require.ErrorContains(t, err, "in-memory")
}
