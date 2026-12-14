// restore_key_writer_force_test.go (KEY-EPOCH-TAILS-1 item 2): a key writer
// run with --force (`encryption init`, `auth-encryption enable`) proceeds past
// a database lock it cannot take, so the restore holding that lock did not stop
// it. Its journal check could not see the restore either until the restore had
// written its journal: in between, the writer generated a DEK and a salt into
// the key directory the restore was about to install its key set into. The
// restore now holds the key-directory lock too, so the writer is refused.
//
// Not t.Parallel() (this package's convention): these tests mutate
// package-level cobra flag vars and the working directory.
package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
)

// TestAdminRestore_ForcedKeyWriterRefusedBeforeJournal runs the key writer in
// a second goroutine while the restore stands at "staged": the database and
// the key set are staged, the journal is not written yet.
//
// Both writers take the key lock before they open the database, so the refused
// writer leaves no file behind and the restore completes. Before
// KEY-LOCK-TAILS-2 item 1, `auth-encryption enable` opened (and so created) the
// live database first; the restore's install step then refused to overwrite
// that empty file and kept its journal.
func TestAdminRestore_ForcedKeyWriterRefusedBeforeJournal(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func() error
		// restoreRefusal is empty when the restore completes, else what it
		// fails closed on.
		restoreRefusal string
	}{
		{"encryption init --force", func() error { return runEncInit(nil, nil) }, ""},
		{"auth-encryption enable --force", func() error {
			authEnableForce = true
			defer func() { authEnableForce = false }()
			return runAuthEnable(nil, nil)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keysDir, origKeys := restoreOntoEmptyKeysDirFixture(t)

			orig := restoreStepHook
			t.Cleanup(func() { restoreStepHook = orig; forceFlag = false })
			var writerErr error
			writerRan := false
			restoreStepHook = func(step string) error {
				if step != "staged" || writerRan {
					return nil
				}
				writerRan = true
				forceFlag = true
				done := make(chan error, 1)
				go func() { done <- tc.run() }()
				writerErr = <-done
				forceFlag = false
				for _, name := range []string{"data.key", "kek.salt"} {
					if _, err := os.Stat(filepath.Join(keysDir, name)); err == nil {
						return fmt.Errorf("the forced key writer created %s beside the restore", name)
					}
				}
				return nil
			}

			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			restoreStepHook = orig
			require.True(t, writerRan, "the restore never reached the staged step; output:\n%s", out)
			require.Error(t, writerErr, "a forced key writer ran beside a restore that had not written its journal yet")
			require.ErrorContains(t, writerErr, "DEK lock")
			if tc.restoreRefusal != "" {
				require.ErrorContains(t, err, tc.restoreRefusal, "output:\n%s", out)
				cfg, cerr := loadConfig()
				require.NoError(t, cerr)
				require.Error(t, restorejournal.RefuseIfPresent(cfg), "a restore that fails after its commit point keeps its journal")
				return
			}
			require.NoError(t, err, "the restore must complete; output:\n%s", out)
			require.Equal(t, origKeys, readKeyBytes(t, keysDir), "the restored key files must be the archive's")
		})
	}
}

// restoreOntoEmptyKeysDirFixture backs up a deployment whose key files live in
// keysDir, empties keysDir and points the config at a fresh data directory: a
// restore onto a new host. It returns keysDir and the backed-up key files.
func restoreOntoEmptyKeysDirFixture(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", liveTestPassphrase)

	keysDir := t.TempDir()
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	require.NoError(t, encryption.NewService(absKeyEncCfg(keysDir), srcDir).Initialize(liveTestPassphrase))
	configPathFlag = writeAbsKeyPathsConfig(t, srcDir, fmt.Sprintf("  type: local\n  database:\n    path: %s\n", filepath.Join(srcDir, "secrets.db")), keysDir)
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = archivePath
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)
	origKeys := readKeyBytes(t, keysDir)

	emptyDir(t, keysDir)
	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	configPathFlag = writeAbsKeyPathsConfig(t, dstDir, fmt.Sprintf("  type: local\n  database:\n    path: %s\n", filepath.Join(dstDir, "secrets.db")), keysDir)
	restoreInput = archivePath
	restoreOverwriteExisting = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0
	return keysDir, origKeys
}

// A restore refused before its journal leaves the target as it found it: the
// key directories and the lock file taking the key lock created are removed.
//
// A cleanup guard for restoreKeyLock.Abandon, not a regression guard against
// an older main: a restore before KEY-EPOCH-TAILS-1 took no key lock and
// created no key directory, so it passes there too. Its red is against an
// Abandon that releases without removing:
// TestAdminRestore_RefusedBeforeJournal_CleanupGuardRedWithoutAbandonRemoval.
func TestAdminRestore_RefusedBeforeJournal_RemovesWhatTheKeyLockCreated(t *testing.T) {
	top := refusedRestoreKeyDirTop(t)
	_, serr := os.Lstat(top)
	require.ErrorIs(t, serr, os.ErrNotExist, "the refused restore left the key directory it created")
}

// The mutant of the guard above: with Abandon's removal turned into a no-op
// the key directory the lock created stays, which is exactly what the guard's
// assertion refuses.
func TestAdminRestore_RefusedBeforeJournal_CleanupGuardRedWithoutAbandonRemoval(t *testing.T) {
	orig := removeAbandonedKeyPath
	removeAbandonedKeyPath = func(string) error { return nil }
	t.Cleanup(func() { removeAbandonedKeyPath = orig })

	top := refusedRestoreKeyDirTop(t)
	_, serr := os.Lstat(top)
	require.NoError(t, serr, "without Abandon's removal the refused restore must leave the key directory, or the cleanup guard proves nothing")
	_, serr = os.Lstat(filepath.Join(top, "keys", "dek.lock"))
	require.NoError(t, serr, "without Abandon's removal the refused restore must leave the lock file it created")
}

// refusedRestoreKeyDirTop runs a restore of a missing archive into a target
// whose key directory (<dir>/vol/keys) does not exist yet, and returns <dir>/vol.
func refusedRestoreKeyDirTop(t *testing.T) string {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	dir := t.TempDir()
	chdirTest(t, dir)
	top := filepath.Join(dir, "vol")
	configPathFlag = writeAbsKeyPathsConfig(t, dir, fmt.Sprintf("  type: local\n  database:\n    path: %s\n", filepath.Join(dir, "secrets.db")), filepath.Join(top, "keys"))
	restoreInput = filepath.Join(dir, "no-such-archive.tar.gz")

	_, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.Error(t, err)
	require.ErrorContains(t, err, "no-such-archive.tar.gz")
	return top
}

// --force bypasses a held database lock, never the key lock: a restore beside
// a holder of dek.lock (a live server, a key writer) is refused.
func TestAdminRestore_Force_RefusedWhileKeyLockHeld(t *testing.T) {
	keysDir, _ := restoreOntoEmptyKeysDirFixture(t)
	holder := encryption.NewService(absKeyEncCfg(keysDir), ".")
	require.NoError(t, holder.AcquireExclusiveKeyLock())
	defer holder.Shutdown()
	forceFlag = true
	t.Cleanup(func() { forceFlag = false })

	_, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.ErrorContains(t, err, "refusing to restore")
	require.ErrorContains(t, err, "DEK lock")
	entries, rerr := os.ReadDir(keysDir)
	require.NoError(t, rerr)
	for _, e := range entries {
		require.Equal(t, "dek.lock", e.Name(), "the refused restore wrote into the key directory")
	}
}
