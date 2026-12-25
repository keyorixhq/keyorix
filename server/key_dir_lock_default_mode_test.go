package main

// KEYS-ROTATE-FIX-1 item 3 (FABLE-INFOSEC-KEYS-1 F8): with the default
// key_dir_lock (flock), an empty key directory on a database that is already
// in use is refused before any key file is written, as it already was with
// key_dir_lock: database.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func keyDirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// TestDefaultKeyDirLock_EmptyKeyDirOnUsedDatabaseWritesNoKeys: the first boot
// seeds the database's DEK epoch; a second boot against the same database with
// an empty key directory (a volume that did not mount, a wrong path) must be
// refused with nothing generated. Before the fix it wrote dek.key, kek.salt
// and keyset.manifest.json there and was refused only afterwards, by the DEK
// epoch guard, leaving a second, unrelated key set next to the deployment's.
func TestDefaultKeyDirLock_EmptyKeyDirOnUsedDatabaseWritesNoKeys(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	require.NoError(t, os.MkdirAll(keys, 0o700))
	dbPath := filepath.Join(dir, "secrets.db")
	cfg := kekFenceSQLiteConfig(dbPath, keys)
	kekFenceMigrate(t, cfg)
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceOldPassphrase)
	first, err := initializeEncryption(cfg, nil)
	require.NoError(t, err, "first boot")
	first.Shutdown()

	empty := filepath.Join(dir, "keys-empty")
	require.NoError(t, os.MkdirAll(empty, 0o700))
	cfg2 := kekFenceSQLiteConfig(dbPath, empty)
	require.False(t, cfg2.Storage.Encryption.KeyDirLockIsDatabase(), "the case is the default lock mode")

	svc, err := initializeEncryption(cfg2, nil)
	if svc != nil {
		svc.Shutdown()
	}
	require.Error(t, err, "a boot with an empty key directory on a used database must be refused")
	for _, name := range keyDirNames(t, empty) {
		if name == "dek.lock" { // the flock file, taken before any check
			continue
		}
		t.Errorf("the refused boot wrote %s into the empty key directory (refusal: %v)", name, err)
	}
	require.Contains(t, err.Error(), "refusing to generate a new DEK", "refused by the pre-generation check, not afterwards")

	// A fresh database still gets its keys on first boot.
	freshKeys := filepath.Join(dir, "keys-fresh")
	require.NoError(t, os.MkdirAll(freshKeys, 0o700))
	cfg3 := kekFenceSQLiteConfig(filepath.Join(dir, "fresh.db"), freshKeys)
	kekFenceMigrate(t, cfg3)
	fresh, err := initializeEncryption(cfg3, nil)
	require.NoError(t, err, "first boot on a fresh database")
	fresh.Shutdown()
	require.FileExists(t, filepath.Join(freshKeys, "dek.key"))
}
