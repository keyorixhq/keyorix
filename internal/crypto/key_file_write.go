package crypto

import (
	"os"
	"path/filepath"

	"github.com/keyorixhq/keyorix/internal/securefiles"
)

// keyFileStore is the durable-write path of a provider's first-run key file
// (the sealed TPM blob, the KMS-wrapped KEK, the password provider's KEK salt).
// Production uses osKeyFileStore; tests substitute one that fails or "crashes"
// at a chosen step.
type keyFileStore interface {
	writeSync(baseDir, rel string, data []byte) error
	rename(oldFull, newFull string) error
	syncDir(dir string) error
}

type osKeyFileStore struct{}

func (osKeyFileStore) writeSync(baseDir, rel string, data []byte) error {
	return securefiles.SecureWriteFileSync(baseDir, rel, data, 0600)
}
func (osKeyFileStore) rename(oldFull, newFull string) error { return os.Rename(oldFull, newFull) }
func (osKeyFileStore) syncDir(dir string) error             { return securefiles.SyncDir(dir) }

// Steps writeKeyFileAtomic reports a failure at.
const (
	keyFileStepWrite   = "write"
	keyFileStepRename  = "rename"
	keyFileStepSyncDir = "sync key directory"
)

// writeKeyFileAtomic commits a provider's key file the way the wrapped DEK is
// committed (ADR-041; keymanager_lifecycle.go ensureWrappedDEKExists): write
// stagingRel (0600) and fsync it, rename it over rel, fsync the directory. A
// crash or a full disk before the rename leaves no file at rel, so the next
// start finds no key file instead of a torn one it cannot read; any leftover
// staging file is overwritten by that start's write. After the rename the file
// is complete; a failed directory sync is still reported. On failure it returns
// the step that failed (keyFileStep*) and the cause.
func writeKeyFileAtomic(store keyFileStore, baseDir, rel, stagingRel string, data []byte) (string, error) {
	if store == nil {
		store = osKeyFileStore{}
	}
	stagingFull := filepath.Join(baseDir, stagingRel)
	full := filepath.Join(baseDir, rel)
	if err := store.writeSync(baseDir, stagingRel, data); err != nil {
		_ = os.Remove(stagingFull)
		return keyFileStepWrite, err
	}
	if err := store.rename(stagingFull, full); err != nil {
		_ = os.Remove(stagingFull)
		return keyFileStepRename, err
	}
	if err := store.syncDir(filepath.Dir(full)); err != nil {
		return keyFileStepSyncDir, err
	}
	return "", nil
}
