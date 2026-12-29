package admin

// INFOSEC-KEK-CLEANUP-1, the effect: after a real rotate-kek the old
// passphrase opened the current DEK through the copies left beside the key
// files; after `admin encryption cleanup-old-keys --confirm` it opens nothing
// in the key directory. Uses only what existed before the command (the command
// by name, through Execute), so against the commit before it this test runs
// and fails on the effect, not on a missing symbol. The helpers here are
// shared with encryption_cleanup_old_keys_test.go.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
)

const (
	cleanupOldPassphrase = "test-passphrase-1234" // sqliteBackupSource's
	cleanupNewPassphrase = "cleanup-old-keys-new-passphrase"
)

// The names the commands leave: migrate-provider, a legacy DEK rotation and
// `admin restore --overwrite-existing` (which renames the live files aside, so
// the bytes are the live files' at that moment).
var cleanupPlanted = []string{
	"dek.key.migrate-backup.1764547200000000000-abcd",
	"dek.key.backup.20261201T000000Z",
	"dek.key.pre-restore-20261201T000000Z",
	"kek.salt.pre-restore-20261201T000000Z",
}

func copyKeyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(to, b, 0o600))
}

// plantPreRotationCopies leaves the copies the commands above leave, of the
// key files as they are now.
func plantPreRotationCopies(t *testing.T) {
	t.Helper()
	for _, name := range cleanupPlanted {
		live := "dek.key"
		if strings.HasPrefix(name, "kek.salt.") {
			live = "kek.salt"
		}
		copyKeyFile(t, live, name)
	}
}

// rotateKEKTo runs the real rotate-kek to newPassphrase and makes it the
// current passphrase.
func rotateKEKTo(t *testing.T, newPassphrase string) {
	t.Helper()
	setBoolFlag(t, &encRotateKEKConfirm, true)
	t.Setenv(encryptionops.NewMasterPassphraseEnvVar, newPassphrase)
	out, err := captureStdout(t, func() error { return runEncRotateKEK(encRotateKEKCmd, nil) })
	require.NoError(t, err, "rotate-kek output:\n%s", out)
	t.Setenv("KEYORIX_MASTER_PASSWORD", newPassphrase)
}

// oldPassphraseFile writes the old passphrase where --old-passphrase-file reads it.
func oldPassphraseFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "old_master_password")
	require.NoError(t, os.WriteFile(p, []byte(cleanupOldPassphrase+"\n"), 0o600))
	return p
}

// rotatedWithLeftovers: an encrypted SQLite source with leftover copies from
// before a completed rotate-kek. It returns the old passphrase's file.
func rotatedWithLeftovers(t *testing.T) string {
	t.Helper()
	resetBackupRestoreFlags(t)
	sqliteBackupSource(t)
	plantPreRotationCopies(t)
	rotateKEKTo(t, cleanupNewPassphrase)
	for _, name := range cleanupPlanted {
		require.FileExists(t, name, "rotate-kek leaves the copies in place")
	}
	return oldPassphraseFile(t)
}

// filesIn reads every regular file in the working directory.
func filesIn(t *testing.T) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	out := map[string][]byte{}
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasSuffix(e.Name(), ".db") || strings.Contains(e.Name(), ".db-") ||
			strings.HasSuffix(e.Name(), ".lock") || strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		require.NoError(t, err)
		out[e.Name()] = b
	}
	return out
}

// opensWithOldPassphrase names every file in the working directory that
// opens as a key set under the old passphrase with any 32-byte file there as
// its salt: what someone holding the old passphrase and this directory opens.
func opensWithOldPassphrase(t *testing.T) []string {
	t.Helper()
	files := filesIn(t)
	var opened []string
	for saltName, salt := range files {
		if len(salt) != 32 {
			continue
		}
		for name := range files {
			svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: name, SaltPath: saltName}, ".")
			if svc.Initialize(cleanupOldPassphrase) == nil {
				opened = append(opened, name+" (salt "+saltName+")")
			}
			svc.Shutdown()
		}
	}
	return opened
}

func TestCleanupOldKeys_OldPassphraseOpensNothingAfterConfirm(t *testing.T) {
	resetBackupRestoreFlags(t)
	sqliteBackupSource(t)
	plantPreRotationCopies(t)
	rotateKEKTo(t, cleanupNewPassphrase)
	require.NotEmpty(t, opensWithOldPassphrase(t), "control: after rotate-kek the old passphrase still opens a leftover copy")

	var code int
	stderr := captureStderr(t, func() {
		_, _ = captureStdout(t, func() error {
			code = Execute([]string{"encryption", "cleanup-old-keys", "--config", configPathFlag, "--confirm",
				"--old-passphrase-file", oldPassphraseFile(t)})
			return nil
		})
	})
	opened := opensWithOldPassphrase(t)
	require.Empty(t, opened, "the old passphrase still opens these after cleanup-old-keys --confirm (exit %d, stderr:\n%s)", code, stderr)
	require.Zero(t, code, "stderr:\n%s", stderr)
}
