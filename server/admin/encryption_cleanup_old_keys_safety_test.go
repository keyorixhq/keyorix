package admin

// INFOSEC-KEK-CLEANUP-2, the safety proof: `admin encryption cleanup-old-keys`
// shreds a wrapped-DEK copy only once it is shown to yield the current DEK
// (it opens with the current key set, or with the old passphrase given), and
// a salt copy only once no wrapped-DEK copy is kept. Every test asserts the
// effect on disk (the file is still there byte for byte, or gone), for the dry
// run and for --confirm. Uses only symbols that existed before this rule, so
// against the commit before it these tests fail on the effect.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

var cleanupModes = [][]string{nil, {"--confirm"}}

// requireGone fails unless name no longer exists (not even as a symlink).
func requireShredded(t *testing.T, name, step string) {
	t.Helper()
	_, err := os.Lstat(name)
	require.True(t, os.IsNotExist(err), "%s: %s must be shredded (lstat: %v)", step, name, err)
}

// plantOlderDEKCopy leaves name, beside the live key files, as a DEK other than
// the current one wrapped under the CURRENT passphrase and salt: what a legacy
// DEK rotation's backup copy is.
func plantOlderDEKCopy(t *testing.T, name, passphrase string) {
	t.Helper()
	dir := t.TempDir()
	copyKeyFile(t, "kek.salt", filepath.Join(dir, "kek.salt"))
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	require.NoError(t, svc.Initialize(passphrase))
	svc.Shutdown()
	copyKeyFile(t, filepath.Join(dir, "dek.key"), name)
	live, err := os.ReadFile("dek.key")
	require.NoError(t, err)
	older, err := os.ReadFile(name)
	require.NoError(t, err)
	require.NotEqual(t, live, older, "control: the planted copy is another wrapped DEK")
}

// Without the old passphrase nothing shows that the copies wrapped under the
// old KEK yield the current DEK: every one is kept, and the salt copy with
// them, in a dry run and with --confirm.
func TestCleanupOldKeys_Safety_CopiesNotProvenByTheCurrentKeySetAreKept(t *testing.T) {
	for _, mode := range cleanupModes {
		t.Run("mode"+strings.Join(mode, ""), func(t *testing.T) {
			rotatedWithLeftovers(t)
			before := filesIn(t)
			code, out, stderr := runCleanupOldKeys(t, mode...)
			require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
			require.NotContains(t, out, "shredded ")
			requireFilesUnchanged(t, before, "cleanup-old-keys "+strings.Join(mode, ""))
			require.Equal(t, 3, strings.Count(out, "KEPT: not shown to yield the current DEK"), out)
			require.Contains(t, out, "kek.salt.pre-restore-20261201T000000Z\n      KEPT: a wrapped-DEK copy is kept")
		})
	}
}

// A copy of the live dek.key (wrapped under the current KEK) is proven by the
// current key set alone and removed with --confirm, without the old
// passphrase; the copies only the old KEK opens stay.
func TestCleanupOldKeys_Safety_CopyProvenByTheCurrentKeySetIsRemoved(t *testing.T) {
	stale := "dek.key.pre-restore-20261215T000000Z"
	for _, mode := range cleanupModes {
		t.Run("mode"+strings.Join(mode, ""), func(t *testing.T) {
			rotatedWithLeftovers(t)
			copyKeyFile(t, "dek.key", stale)
			before := filesIn(t)
			code, out, stderr := runCleanupOldKeys(t, mode...)
			require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
			require.Contains(t, out, stale+"\n      wrapped DEK of dek.key")
			require.Contains(t, out, "opens with the CURRENT key set and yields the CURRENT DEK")
			if mode == nil {
				requireFilesUnchanged(t, before, "dry run")
				return
			}
			require.Contains(t, out, "shredded "+stale)
			requireShredded(t, stale, "--confirm")
			delete(before, stale)
			requireFilesUnchanged(t, before, "--confirm")
		})
	}
}

// A copy that opens with the old passphrase but yields ANOTHER DEK (a legacy
// DEK rotation's backup) is kept even with the old passphrase given; the
// copies of the current DEK go, the salt copy stays because it opens the kept one.
func TestCleanupOldKeys_Safety_CopyOfAnotherDEKIsKept(t *testing.T) {
	older := "dek.key.backup.20261101T000000Z"
	for _, mode := range cleanupModes {
		t.Run("mode"+strings.Join(mode, ""), func(t *testing.T) {
			resetBackupRestoreFlags(t)
			sqliteBackupSource(t)
			plantPreRotationCopies(t)
			plantOlderDEKCopy(t, older, cleanupOldPassphrase)
			rotateKEKTo(t, cleanupNewPassphrase)
			oldFile := oldPassphraseFile(t)
			before := filesIn(t)

			code, out, stderr := runCleanupOldKeys(t, append([]string{"--old-passphrase-file", oldFile}, mode...)...)
			require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
			require.Contains(t, out, older+"\n      wrapped DEK of dek.key")
			require.Contains(t, out, "yields an older DEK")
			if mode == nil {
				requireFilesUnchanged(t, before, "dry run")
				return
			}
			kept := map[string][]byte{older: before[older], "kek.salt.pre-restore-20261201T000000Z": before["kek.salt.pre-restore-20261201T000000Z"],
				"dek.key": before["dek.key"], "kek.salt": before["kek.salt"]}
			requireFilesUnchanged(t, kept, "--confirm")
			for _, name := range cleanupPlanted[:3] {
				requireShredded(t, name, "--confirm")
			}
		})
	}
}

// A file that does not open at all (random bytes named like a legacy backup)
// is kept, with the old passphrase given and without it.
func TestCleanupOldKeys_Safety_UnopenableCopyIsKept(t *testing.T) {
	junk := "dek.key.backup.20261102T000000Z"
	for _, withOld := range []bool{false, true} {
		for _, mode := range cleanupModes {
			t.Run(fmt.Sprintf("old=%v,mode%s", withOld, strings.Join(mode, "")), func(t *testing.T) {
				oldFile := rotatedWithLeftovers(t)
				b := make([]byte, 60)
				_, err := rand.Read(b)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(junk, b, 0o600))
				args := mode
				if withOld {
					args = append([]string{"--old-passphrase-file", oldFile}, mode...)
				}
				code, out, stderr := runCleanupOldKeys(t, args...)
				require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
				requireFilesUnchanged(t, map[string][]byte{junk: b}, "cleanup-old-keys")
				require.NotContains(t, out, "shredded "+junk)
			})
		}
	}
}

// A pending DEK an interrupted key change moved aside is kept without proof,
// in both modes; with the old passphrase showing it holds the current DEK it goes.
func TestCleanupOldKeys_Safety_UnboundPendingKeptWithoutProof(t *testing.T) {
	aside := "dek.key.unbound-pending-20261202T000000.000000000Z"
	for _, withOld := range []bool{false, true} {
		for _, mode := range cleanupModes {
			t.Run(fmt.Sprintf("old=%v,mode%s", withOld, strings.Join(mode, "")), func(t *testing.T) {
				oldFile := rotatedWithLeftovers(t)
				copyKeyFile(t, "dek.key.pre-restore-20261201T000000Z", aside) // the current DEK under the old KEK
				before := filesIn(t)
				args := mode
				if withOld {
					args = append([]string{"--old-passphrase-file", oldFile}, mode...)
				}
				code, out, stderr := runCleanupOldKeys(t, args...)
				require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
				if withOld && mode != nil {
					require.Contains(t, out, "shredded "+aside)
					requireShredded(t, aside, "--confirm with the proof")
					return
				}
				requireFilesUnchanged(t, map[string][]byte{aside: before[aside]}, "no proof or dry run")
			})
		}
	}
}

// A symlink named like a leftover copy is never listed, read through or
// removed: neither the link nor what it points at (here the LIVE dek.key, and
// a file outside the key directory) changes.
func TestCleanupOldKeys_Safety_SymlinkNotFollowed(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	for _, mode := range cleanupModes {
		t.Run("mode"+strings.Join(mode, ""), func(t *testing.T) {
			oldFile := rotatedWithLeftovers(t)
			require.NoError(t, os.WriteFile(outside, []byte("not a key"), 0o600))
			links := map[string]string{
				"dek.key.pre-restore-20261216T000000Z": "dek.key",
				"dek.key.backup.20261216T000000Z":      outside,
			}
			for link, target := range links {
				require.NoError(t, os.Symlink(target, link))
			}
			live := keyFilesSnapshot(t, nil)

			code, out, stderr := runCleanupOldKeys(t, append([]string{"--old-passphrase-file", oldFile}, mode...)...)
			require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
			requireFilesUnchanged(t, live, "live key files behind a symlink")
			requireFilesUnchanged(t, map[string][]byte{outside: []byte("not a key")}, "file outside the key directory")
			for link, target := range links {
				require.NotContains(t, out, link)
				got, err := os.Readlink(link)
				require.NoError(t, err, "the symlink %s must stay", link)
				require.Equal(t, target, got)
			}
		})
	}
}

// --confirm with a failing audit write removes nothing, with copies proven by
// the old passphrase (so something would be removed).
func TestCleanupOldKeys_Safety_ConfirmWithFailingAuditRemovesNothing(t *testing.T) {
	oldFile := rotatedWithLeftovers(t)
	cfg, err := loadConfig()
	require.NoError(t, err)
	before := filesIn(t)
	withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	code, out, stderr := runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.NotZero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.Contains(t, stderr, "audit")
	require.NotContains(t, out, "shredded ")
	requireFilesUnchanged(t, before, "--confirm under an audit outage")
}

// A second --confirm is idempotent: it finds nothing more to remove, the
// files the first one kept are unchanged, and it is recorded.
func TestCleanupOldKeys_Safety_SecondRunIsIdempotent(t *testing.T) {
	oldFile := rotatedWithLeftovers(t)
	keptAside := "dek.key.unbound-pending-20261201T000000.000000000Z"
	b := make([]byte, 60)
	_, err := rand.Read(b)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keptAside, b, 0o600))

	code, out, stderr := runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	for _, name := range cleanupPlanted[:3] {
		requireShredded(t, name, "first --confirm")
	}
	after := filesIn(t)
	require.Contains(t, after, keptAside)

	code, out, stderr = runCleanupOldKeys(t, "--confirm", "--old-passphrase-file", oldFile)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.NotContains(t, out, "shredded ")
	require.Equal(t, after, filesIn(t), "a second --confirm changed the directory")
	require.Len(t, auditEventsNamed(t, cleanupOldKeysEventType), 2, "every run is recorded")
}

// The refusals before the database lock (encryption off, remote storage, an
// interrupted-restore journal) remove nothing, in both modes and with the
// proof given.
func TestCleanupOldKeys_Safety_PreLockRefusalsRemoveNothing(t *testing.T) {
	cases := []struct {
		name string
		edit func(t *testing.T, cfg *config.Config)
		want string
	}{
		{"encryption off", func(t *testing.T, cfg *config.Config) { cfg.Storage.Encryption.Enabled = false },
			"encryption is disabled in configuration"},
		{"remote storage", func(t *testing.T, cfg *config.Config) { cfg.Storage.Type = "remote" },
			"it must run on the server host"},
		{"a restore journal", func(t *testing.T, cfg *config.Config) {
			journal, err := restorejournal.Path(cfg)
			require.NoError(t, err)
			require.NotEmpty(t, journal)
			require.NoError(t, os.WriteFile(journal, []byte(`{}`), 0o600))
		}, "admin restore --recover"},
	}
	for _, tc := range cases {
		for _, confirm := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s,confirm=%v", tc.name, confirm), func(t *testing.T) {
				oldFile := rotatedWithLeftovers(t)
				before := filesIn(t)
				cfg, err := loadConfig()
				require.NoError(t, err)
				tc.edit(t, cfg)
				old := encCleanupOldKeysOldSource
				encCleanupOldKeysOldSource = crypto.PassphraseSource{FilePath: oldFile}
				t.Cleanup(func() { encCleanupOldKeysOldSource = old })
				var runErr error
				out, _ := captureStdout(t, func() error { runErr = cleanupOldKeys(cfg, confirm); return nil })
				require.ErrorContains(t, runErr, cleanupOldKeysCmdName+" refused, nothing was removed")
				require.ErrorContains(t, runErr, tc.want)
				require.NotContains(t, out, "shredded ")
				requireFilesUnchanged(t, before, tc.name)
			})
		}
	}
}
