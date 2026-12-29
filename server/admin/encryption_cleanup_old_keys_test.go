package admin

// INFOSEC-KEK-CLEANUP-1: after `rotate-kek` the old passphrase still opened the
// copies of the DEK other commands left beside the live key files, and no
// command removed most of them. `admin encryption cleanup-old-keys` lists them
// (dry run by default) and shreds them with --confirm. Driven through Execute
// on a real encrypted SQLite source and a real rotate-kek; the PostgreSQL leg
// is encryption_cleanup_old_keys_postgres_test.go.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// runCleanupOldKeys runs the command through Execute, as the binary does.
func runCleanupOldKeys(t *testing.T, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	oldConfirm, oldSrc := encCleanupOldKeysConfirm, encCleanupOldKeysOldSource
	// cobra keeps a flag's value between Execute calls
	encCleanupOldKeysConfirm = false
	encCleanupOldKeysOldSource = crypto.PassphraseSource{FlagPrefix: oldSrc.FlagPrefix}
	t.Cleanup(func() { encCleanupOldKeysConfirm, encCleanupOldKeysOldSource = oldConfirm, oldSrc })
	args := append([]string{"encryption", cleanupOldKeysCmdName, "--config", configPathFlag}, extra...)
	stderr = captureStderr(t, func() {
		stdout, _ = captureStdout(t, func() error {
			code = Execute(args)
			return nil
		})
	})
	return code, stdout, stderr
}

// (1)+(2) A rotation leaves the copies, they still open with the old
// passphrase, and the dry run lists them, says so, records it, removes nothing.
func TestCleanupOldKeys_DryRunListsAndRemovesNothing(t *testing.T) {
	oldFile := rotatedWithLeftovers(t)
	require.NotEmpty(t, opensWithOldPassphrase(t), "control: after rotate-kek the old passphrase still opens a leftover copy")
	before := filesIn(t)

	code, out, stderr := runCleanupOldKeys(t, "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	for _, name := range cleanupPlanted {
		require.Contains(t, out, name)
	}
	require.Contains(t, out, "dek.key.pre-restore-20261201T000000Z\n      wrapped DEK of dek.key")
	require.Equal(t, 3, strings.Count(out, "OPENS with the old passphrase (salt kek.salt.pre-restore-20261201T000000Z) and yields the CURRENT DEK"), out)
	require.Contains(t, out, "dry run: 4 leftover key copy(ies), 0 kept, 3 open(s) with the old passphrase given")
	requireFilesUnchanged(t, before, "dry run")

	evs := auditEventsNamed(t, cleanupOldKeysPreviewEventType)
	require.Len(t, evs, 1, "a dry run is recorded")
	require.True(t, *evs[0].Success)
	require.Equal(t, adminActorType, evs[0].ActorType)
	require.Contains(t, evs[0].Description, "dek.key.migrate-backup.1764547200000000000-abcd")
	require.NotContains(t, evs[0].Description, cleanupOldPassphrase)
	require.Empty(t, auditEventsNamed(t, cleanupOldKeysEventType))
}

// (3)+(5) --confirm with the old passphrase (the proof that they yield the
// current DEK) shreds them; afterwards the old passphrase opens nothing in
// the key directory, the current one still opens the live set, and a second
// run has nothing to do.
func TestCleanupOldKeys_ConfirmRemovesThemAndTheOldPassphraseOpensNothing(t *testing.T) {
	oldFile := rotatedWithLeftovers(t)
	live := keyFilesSnapshot(t, nil)

	code, out, stderr := runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	for _, name := range cleanupPlanted {
		require.Contains(t, out, "shredded "+name)
		require.NoFileExists(t, name)
	}
	requireFilesUnchanged(t, live, "cleanup-old-keys --confirm")
	require.Empty(t, opensWithOldPassphrase(t), "the old passphrase still opens a file the command covers")
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, ".")
	require.NoError(t, svc.Initialize(cleanupNewPassphrase), "the live key set must still open")
	svc.Shutdown()

	evs := auditEventsNamed(t, cleanupOldKeysEventType)
	require.Len(t, evs, 1)
	require.True(t, *evs[0].Success)
	require.Contains(t, evs[0].Description, "shredded 4 copy(ies)")

	code, out, stderr = runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.Contains(t, out, "No leftover key copies")
	require.Len(t, auditEventsNamed(t, cleanupOldKeysEventType), 2, "every run is recorded")
}

// A pending DEK an interrupted key change moved aside can hold a DEK other
// than the current one: it is kept unless the old passphrase shows it holds
// the current DEK.
func TestCleanupOldKeys_MovedAsidePendingDEKKeptUnlessShownCurrent(t *testing.T) {
	oldFile := rotatedWithLeftovers(t)
	unknown := "dek.key.unbound-pending-20261201T000000.000000000Z"
	b := make([]byte, 60)
	_, err := rand.Read(b)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(unknown, b, 0o600))
	current := "dek.key.unbound-pending-20261202T000000.000000000Z"
	copyKeyFile(t, "dek.key.pre-restore-20261201T000000Z", current) // the current DEK under the old KEK

	code, out, stderr := runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.FileExists(t, unknown, "a moved-aside pending DEK not shown to hold the current DEK was removed")
	require.Contains(t, out, "KEPT: not shown to yield the current DEK")
	require.NoFileExists(t, current)
	require.Contains(t, out, "shredded "+current)
}

// (4) Every refusal: it says why, exits non-zero, removes nothing, for a dry
// run and --confirm alike; where it holds the database lock it records it.
func TestCleanupOldKeys_Refusals(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(t *testing.T) (release func())
		want     string
		recorded bool
	}{
		{"a DEK staging file is present", func(t *testing.T) func() {
			plantStagingFiles(t, testDEKPending)
			return func() {}
		}, "a rotation staging file is present (" + testDEKPending + ")", true},
		{"the current key set does not open with the current passphrase", func(t *testing.T) func() {
			t.Setenv("KEYORIX_MASTER_PASSWORD", cleanupOldPassphrase)
			return func() {}
		}, "the current key set does not open with the current passphrase", true},
		{"the database's KEK epoch is not this key set's", func(t *testing.T) func() {
			setCleanupKEKEpoch(t, "kep-00000000000000000000000000000000")
			return func() {}
		}, "this server's KEK is not the KEK the database is under", true},
		{"the database records no KEK epoch", func(t *testing.T) func() {
			setCleanupKEKEpoch(t, "")
			return func() {}
		}, "the database records no KEK epoch", true},
		{"a server holds the database", func(t *testing.T) func() {
			cfg, err := loadConfig()
			require.NoError(t, err)
			p, err := serverguard.AcquirePresence(cfg)
			require.NoError(t, err)
			return func() { _ = p.Release() }
		}, "refused, nothing was removed", false},
		{"another process holds the key lock", func(t *testing.T) func() {
			svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, ".")
			require.NoError(t, svc.AcquireExclusiveKeyLock())
			return svc.Shutdown
		}, "is using this key directory", true},
	}
	for _, tc := range cases {
		for _, mode := range [][]string{nil, {"--confirm"}} {
			t.Run(tc.name+strings.Join(mode, ""), func(t *testing.T) {
				rotatedWithLeftovers(t)
				release := tc.setup(t)
				before := filesIn(t)
				code, out, stderr := runCleanupOldKeys(t, mode...)
				release()
				require.NotZero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
				require.Contains(t, stderr, cleanupOldKeysCmdName+" refused, nothing was removed")
				require.Contains(t, stderr, tc.want)
				requireFilesUnchanged(t, before, tc.name)
				require.Empty(t, auditEventsNamed(t, cleanupOldKeysEventType))
				require.Empty(t, auditEventsNamed(t, cleanupOldKeysPreviewEventType))
				if tc.recorded {
					evs := auditEventsNamed(t, cleanupOldKeysRefusedEventType)
					require.Len(t, evs, 1, "stderr:\n%s", stderr)
					require.False(t, *evs[0].Success)
				} else {
					require.Contains(t, stderr, "note: this refusal was not recorded to the audit chain")
					require.Empty(t, auditEventsNamed(t, cleanupOldKeysRefusedEventType))
				}
			})
		}
	}
}

// setCleanupKEKEpoch sets the database's kek.epoch to v, or deletes it for "".
func setCleanupKEKEpoch(t *testing.T, v string) {
	t.Helper()
	cfg, err := loadConfig()
	require.NoError(t, err)
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	q := db.Model(&models.SystemMetadata{}).Where("key = ?", encryption.KEKEpochMetadataKey)
	if v == "" {
		require.NoError(t, q.Delete(&models.SystemMetadata{}).Error)
		return
	}
	require.NoError(t, q.Update("value", v).Error)
}

// An audit outage: --confirm records the removal before it happens, so it is
// refused with every copy in place; a dry run reports and exits non-zero.
func TestCleanupOldKeys_AuditOutage_RemovesNothing(t *testing.T) {
	oldFile := rotatedWithLeftovers(t)
	cfg, err := loadConfig()
	require.NoError(t, err)
	before := filesIn(t)
	withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, "") })

	for _, mode := range [][]string{nil, {"--confirm"}} {
		code, out, stderr := runCleanupOldKeys(t, append([]string{"--old-passphrase-file", oldFile}, mode...)...)
		require.NotZero(t, code, "%v\nstdout:\n%s\nstderr:\n%s", mode, out, stderr)
		require.Contains(t, stderr, "audit")
		require.NotContains(t, out, "shredded ")
		requireFilesUnchanged(t, before, "cleanup-old-keys under an audit outage")
	}

	withConfigDB(t, cfg, func(db *gorm.DB) { clearAuditOutage(t, db) })
	code, out, stderr := runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	for _, name := range cleanupPlanted {
		require.NoFileExists(t, name)
	}
}
