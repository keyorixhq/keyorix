// backup_require_valid_chain_test.go covers TRIAGE-3 T09 (Andrei's option b,
// 2026-12-04): `admin backup` on an audit chain broken by a modified row warns
// on stderr and still takes the backup (exit 0); --require-valid-chain refuses
// it (non-zero exit, no archive). Driven through Execute, as the binary runs.
// SQLite always; Postgres when KEYORIX_TEST_PG_DSN is set. Not t.Parallel():
// package-level cobra flag vars and chdir.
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
	"github.com/keyorixhq/keyorix/internal/storage"
)

// runBackupWithArgs runs `admin backup --output archivePath extra...` through
// Execute and returns the exit code, stdout and stderr.
func runBackupWithArgs(t *testing.T, archivePath string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	// Reset through cobra, not the var: cobra keeps a flag's value across
	// Execute calls (the error is the flag being unknown before the fix).
	t.Cleanup(func() { _ = backupCmd.Flags().Set("require-valid-chain", "false") })
	args := append([]string{"backup", "--config", configPathFlag, "--output", archivePath}, extra...)
	stderr = captureStderr(t, func() {
		stdout, _ = captureStdout(t, func() error {
			code = Execute(args)
			return nil
		})
	})
	return code, stdout, stderr
}

// chainBackupSource seeds a signed, purged and checkpointed audit chain in the
// source the config at configPathFlag names (verify-audit: VALID) and, when
// tamper is set, modifies one chained row afterwards (BROKEN).
func chainBackupSource(t *testing.T, writeConfig func(dir string) string, tamper bool) {
	t.Helper()
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, srcDir)
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	configPathFlag = writeConfig(srcDir)
	cfg, err := loadConfig()
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	seedPurgedAuditChain(t, st, svc)
	serveFirstAuditTick(t, cfg)
	if !tamper {
		return
	}
	gdb, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(gdb)
	res := gdb.Exec("UPDATE audit_events SET description = ? WHERE id = (SELECT MIN(id) FROM audit_events WHERE event_type = ?)",
		"modified after the fact", "secret.updated")
	require.NoError(t, res.Error)
	require.EqualValues(t, 1, res.RowsAffected, "test bug: no chained row was modified")
}

func requireBrokenChainBackupBehaviour(t *testing.T) {
	t.Helper()
	// Default: warned, taken, exit 0.
	archive := filepath.Join(t.TempDir(), "broken-default.tar.gz")
	code, stdout, stderr := runBackupWithArgs(t, archive)
	require.Equal(t, 0, code, "the default must stay exit 0 on a broken chain; stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stdout, "verify-audit on the source database: BROKEN")
	require.Contains(t, stderr, "WARNING: the source database's audit chain is BROKEN")
	require.Contains(t, stderr, "--require-valid-chain")
	_, statErr := os.Stat(archive)
	require.NoError(t, statErr, "the default must still write the archive")

	// --require-valid-chain: refused, non-zero, nothing written.
	archive = filepath.Join(t.TempDir(), "broken-required.tar.gz")
	code, stdout, stderr = runBackupWithArgs(t, archive, "--require-valid-chain")
	require.NotEqual(t, 0, code, "--require-valid-chain must refuse a broken chain; stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stderr, "refusing the backup (--require-valid-chain)")
	require.Contains(t, stderr, "says BROKEN, not VALID")
	_, statErr = os.Stat(archive)
	require.True(t, os.IsNotExist(statErr), "a refused backup must not leave an archive (stat: %v)", statErr)
}

func requireValidChainBackupBehaviour(t *testing.T) {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "valid-required.tar.gz")
	code, stdout, stderr := runBackupWithArgs(t, archive, "--require-valid-chain")
	require.Equal(t, 0, code, "a VALID chain must pass --require-valid-chain; stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stdout, "verify-audit on the source database: VALID")
	require.NotContains(t, stderr, "WARNING")
	_, statErr := os.Stat(archive)
	require.NoError(t, statErr)
}

func sqliteChainConfig(t *testing.T) func(string) string {
	return func(dir string) string { return writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "secrets.db")) }
}

func postgresChainConfig(t *testing.T) func(string) string {
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	return func(dir string) string { return writePostgresBackupRestoreTestConfig(t, dir, dsn) }
}

func TestAdminBackup_BrokenChain_WarnsByDefault_RefusesWithRequireValidChain_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, sqliteChainConfig(t), true)
	requireBrokenChainBackupBehaviour(t)
}

func TestAdminBackup_BrokenChain_WarnsByDefault_RefusesWithRequireValidChain_Postgres(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, postgresChainConfig(t), true)
	requireBrokenChainBackupBehaviour(t)
}

func TestAdminBackup_ValidChain_PassesRequireValidChain_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, sqliteChainConfig(t), false)
	requireValidChainBackupBehaviour(t)
}

func TestAdminBackup_ValidChain_PassesRequireValidChain_Postgres(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, postgresChainConfig(t), false)
	requireValidChainBackupBehaviour(t)
}

// An unauthenticated chain (no keyed server ever checkpointed it) is
// INDETERMINATE: no warning by default, refused with --require-valid-chain.
func TestAdminBackup_IndeterminateChain_RefusedOnlyWithRequireValidChain_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, srcDir)
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	cfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	require.NoError(t, auditAdminAction(cfg, "admin.init", "unsigned audit event (test)"))

	archive := filepath.Join(t.TempDir(), "indeterminate-default.tar.gz")
	code, stdout, stderr := runBackupWithArgs(t, archive)
	require.Equal(t, 0, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stdout, "verify-audit on the source database: INDETERMINATE")
	require.NotContains(t, stderr, "WARNING")

	archive = filepath.Join(t.TempDir(), "indeterminate-required.tar.gz")
	code, stdout, stderr = runBackupWithArgs(t, archive, "--require-valid-chain")
	require.NotEqual(t, 0, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stderr, "says INDETERMINATE, not VALID")
	_, statErr := os.Stat(archive)
	require.True(t, os.IsNotExist(statErr), "a refused backup must not leave an archive (stat: %v)", statErr)
}

// A walk that cannot run (here: audit.offline_anchor_path holds no anchor
// bundle) is a warning by default and a refusal with --require-valid-chain.
func requireUnverifiableChainBackupBehaviour(t *testing.T) {
	t.Helper()
	anchor := filepath.Join(t.TempDir(), "anchor.json")
	require.NoError(t, os.WriteFile(anchor, []byte("not an anchor bundle"), 0o600))
	f, err := os.OpenFile(configPathFlag, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = fmt.Fprintf(f, "audit:\n  offline_anchor_path: %q\n", anchor)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	archive := filepath.Join(t.TempDir(), "unverifiable-default.tar.gz")
	code, stdout, stderr := runBackupWithArgs(t, archive)
	require.Equal(t, 0, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stderr, "WARNING: the source database's audit chain could not be verified")
	_, statErr := os.Stat(archive)
	require.NoError(t, statErr, "the default must still write the archive")

	archive = filepath.Join(t.TempDir(), "unverifiable-required.tar.gz")
	code, stdout, stderr = runBackupWithArgs(t, archive, "--require-valid-chain")
	require.NotEqual(t, 0, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	require.Contains(t, stderr, "the source database's audit chain could not be verified")
	require.Contains(t, stderr, "no archive was written")
	_, statErr = os.Stat(archive)
	require.True(t, os.IsNotExist(statErr), "a refused backup must not leave an archive (stat: %v)", statErr)
}

func TestAdminBackup_UnverifiableChain_WarnsByDefault_RefusesWithRequireValidChain_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, sqliteChainConfig(t), false)
	requireUnverifiableChainBackupBehaviour(t)
}

func TestAdminBackup_UnverifiableChain_WarnsByDefault_RefusesWithRequireValidChain_Postgres(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	chainBackupSource(t, postgresChainConfig(t), false)
	requireUnverifiableChainBackupBehaviour(t)
}
