// restore_key_lock_abandon_test.go (KEY-RESTORE-TAILS-3 item 1): a restore
// refused before its journal used to unlink the dek.lock it created while
// still holding it, then unlock. A key writer that had already opened the file
// then locked the orphan inode while a third process created and locked a new
// dek.lock at the path: two holders of the one key-directory lock.
//
// Not t.Parallel() (this package's convention).
package admin

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// Writer B opens dek.lock while the restore holds it and flocks it after the
// restore abandons; writer C then takes the lock through the path. With the
// lock file kept both are the same inode, so C is refused while B holds it.
func TestRestoreKeyLock_AbandonKeepsKeyWritersMutuallyExclusive(t *testing.T) {
	for _, tc := range []struct {
		name         string
		keyDirExists bool
		// writerC takes the exclusive key lock through the path and returns
		// a release func.
		writerC func(t *testing.T, cfg *config.Config) (func(), error)
	}{
		{"restore created dek.lock, key writer after", true, func(t *testing.T, cfg *config.Config) (func(), error) {
			svc := encryption.NewService(&cfg.Storage.Encryption, ".")
			if err := svc.AcquireExclusiveKeyLock(); err != nil {
				return nil, err
			}
			return svc.Shutdown, nil
		}},
		{"restore created the key directory, restore after", false, func(t *testing.T, cfg *config.Config) (func(), error) {
			l, err := acquireRestoreKeyLock(cfg)
			if err != nil {
				return nil, err
			}
			return l.Release, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keysDir := filepath.Join(t.TempDir(), "vol", "keys")
			if tc.keyDirExists {
				require.NoError(t, os.MkdirAll(keysDir, 0o700))
			}
			cfg := &config.Config{}
			cfg.Storage.Encryption = *absKeyEncCfg(keysDir)

			l, err := acquireRestoreKeyLock(cfg)
			require.NoError(t, err)
			require.NotNil(t, l)
			b, err := os.OpenFile(filepath.Join(keysDir, "dek.lock"), os.O_RDWR, 0)
			require.NoError(t, err, "writer B opens dek.lock while the restore holds it")
			t.Cleanup(func() { _ = b.Close() })

			l.Abandon()
			require.NoError(t, syscall.Flock(int(b.Fd()), syscall.LOCK_EX|syscall.LOCK_NB), "writer B takes the lock once the restore abandoned it")

			release, err := tc.writerC(t, cfg)
			if err == nil {
				release()
				t.Fatal("two key writers hold dek.lock at once: Abandon unlinked the file writer B had locked")
			}
			require.ErrorContains(t, err, "DEK lock")
		})
	}
}

// A restore refused before its journal leaves the key directory it created
// with an empty dek.lock and nothing else: no key material, and the lock file
// every other key command leaves too. It guards restoreKeyLock.Abandon: a
// version that unlinks dek.lock and the key directory it created (the cleanup
// this test replaced, KEY-RESTORE-TAILS-3) fails it at the ReadDir, and fails
// AbandonKeepsKeyWritersMutuallyExclusive above on the second holder. Both were
// watched red against such an Abandon through `go test -overlay` (KEY-EPOCH-TAILS-1
// item 3 leftover, TESTS-TAILS-DEC-1 item 3).
func TestAdminRestore_RefusedBeforeJournal_LeavesOnlyAnEmptyLockFile(t *testing.T) {
	keysDir := filepath.Join(refusedRestoreKeyDirTop(t), "keys")
	entries, err := os.ReadDir(keysDir)
	require.NoError(t, err, "the refused restore must keep the key directory holding dek.lock")
	require.Len(t, entries, 1)
	require.Equal(t, "dek.lock", entries[0].Name())
	info, err := entries[0].Info()
	require.NoError(t, err)
	require.Zero(t, info.Size(), "dek.lock carries no content")
}
