package admin

// INFOSEC-KEK-CLEANUP-1, PostgreSQL leg of encryption_cleanup_old_keys_test.go:
// a real rotate-kek on a PostgreSQL database leaves the copies; the dry run
// lists them and removes nothing, --confirm shreds them and the old passphrase
// opens nothing after; with --force past a live replica's presence lock the
// command is refused as a KEK change is. Gated on KEYORIX_TEST_PG_DSN.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/serverguard"
)

// pgRotatedWithLeftovers: an encrypted PostgreSQL source with the copies from
// before a completed rotate-kek. It returns the old passphrase's file.
func pgRotatedWithLeftovers(t *testing.T) string {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", cleanupOldPassphrase)
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	dir := t.TempDir()
	chdirTest(t, dir)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	require.NoError(t, svc.Initialize(cleanupOldPassphrase))
	svc.Shutdown()
	configPathFlag = writePostgresBackupRestoreTestConfig(t, dir, dsn)
	cfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	plantPreRotationCopies(t)
	rotateKEKTo(t, cleanupNewPassphrase)
	return oldPassphraseFile(t)
}

func TestCleanupOldKeys_Postgres_DryRunThenConfirm(t *testing.T) {
	oldFile := pgRotatedWithLeftovers(t)
	require.NotEmpty(t, opensWithOldPassphrase(t), "control: after rotate-kek the old passphrase still opens a leftover copy")
	before := filesIn(t)

	code, out, stderr := runCleanupOldKeys(t, "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.Equal(t, 3, strings.Count(out, "yields the CURRENT DEK"), out)
	requireFilesUnchanged(t, before, "dry run")
	require.Len(t, auditEventsNamed(t, cleanupOldKeysPreviewEventType), 1)

	code, out, stderr = runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	for _, name := range cleanupPlanted {
		require.NoFileExists(t, name)
	}
	require.Empty(t, opensWithOldPassphrase(t), "the old passphrase still opens a file the command covers")
	evs := auditEventsNamed(t, cleanupOldKeysEventType)
	require.Len(t, evs, 1)
	require.True(t, *evs[0].Success)
}

func TestCleanupOldKeys_Postgres_ForceNextToLiveReplica_Refused(t *testing.T) {
	pgRotatedWithLeftovers(t)
	cfg, err := loadConfig()
	require.NoError(t, err)
	presence, err := serverguard.AcquirePresence(cfg)
	require.NoError(t, err)
	defer presence.Release() //nolint:errcheck
	defer func() { forceFlag, lockBypass = false, "" }()
	before := filesIn(t)

	for _, mode := range [][]string{{"--force"}, {"--force", "--confirm"}} {
		code, out, stderr := runCleanupOldKeys(t, mode...)
		require.NotZero(t, code, "%v ran next to a live replica:\nstdout:\n%s\nstderr:\n%s", mode, out, stderr)
		require.Contains(t, stderr, "--force cannot override it for a KEK change")
		require.Contains(t, stderr, "note: this refusal was not recorded to the audit chain")
		requireFilesUnchanged(t, before, strings.Join(mode, " "))
	}
	require.Empty(t, auditEventsNamed(t, cleanupOldKeysEventType))
	require.Empty(t, auditEventsNamed(t, cleanupOldKeysPreviewEventType))
}
