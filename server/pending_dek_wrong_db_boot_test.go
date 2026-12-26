package main

// KEYS-ROTATE-REAL-BOOT-1 item 1 (#6101): the ErrPendingDEKWithoutDEKEpoch
// refusal on the real boot path. CreateStorage's migrations (schema_epoch,
// schema_min_compatible_epoch, service_accounts_purge_v1) and, with
// key_dir_lock: database, recordKeyDirLockMode write system_metadata rows
// before initializeEncryption runs, so a freshly migrated wrong database must
// not count as "the database the rotation ran against" because of them.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/stretchr/testify/require"
)

// pendingDEKKeyDir boots cfgRight once (keys generated, its DEK epoch seeded)
// and then stages a dek.key.pending in keyDir, as a DEK rotation leaves it when
// it is killed between its sweep commit and the rename. It returns the bytes.
func pendingDEKKeyDir(t *testing.T, cfgRight *config.Config, keyDir string) []byte {
	t.Helper()
	kekFenceMigrate(t, cfgRight)
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceOldPassphrase)
	first, err := initializeEncryption(cfgRight, nil)
	require.NoError(t, err, "first boot on the right database")
	first.Shutdown()
	pending := bytes.Repeat([]byte{0x5a}, 32)
	require.NoError(t, os.WriteFile(filepath.Join(keyDir, "dek.key.pending"), pending, 0o600))
	return pending
}

// requireWrongDBBootRefused migrates cfgWrong through the real CreateStorage
// (and records the key_dir_lock mode when the config uses the database lock,
// as initializeCoreService does), boots it and requires the
// ErrPendingDEKWithoutDEKEpoch refusal with dek.key.pending untouched.
func requireWrongDBBootRefused(t *testing.T, cfgWrong *config.Config, keyDir string, pending []byte) {
	t.Helper()
	kekFenceMigrate(t, cfgWrong)
	if cfgWrong.Storage.Encryption.KeyDirLockIsDatabase() {
		require.NoError(t, recordKeyDirLockMode(cfgWrong))
	}
	svc, err := initializeEncryption(cfgWrong, nil)
	if svc != nil {
		svc.Shutdown()
	}
	if !errors.Is(err, encryption.ErrPendingDEKWithoutDEKEpoch) {
		t.Errorf("boot against a freshly migrated database that records no DEK while the key directory holds dek.key.pending: err = %v, "+
			"want ErrPendingDEKWithoutDEKEpoch (the migration markers in system_metadata made the wrong database count as used)", err)
	}
	got, rerr := os.ReadFile(filepath.Join(keyDir, "dek.key.pending")) // #nosec G304 -- test temp dir
	if rerr != nil || !bytes.Equal(got, pending) {
		t.Fatalf("the boot against the wrong database moved or changed dek.key.pending (read: %v); it may be the only copy of the right database's DEK", rerr)
	}
}

// TestBoot_PendingDEKOnFreshlyMigratedWrongDatabaseRefused_SQLite: same key
// directory, second SQLite file that was only migrated.
func TestBoot_PendingDEKOnFreshlyMigratedWrongDatabaseRefused_SQLite(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	require.NoError(t, os.MkdirAll(keys, 0o700))
	pending := pendingDEKKeyDir(t, kekFenceSQLiteConfig(filepath.Join(dir, "right.db"), keys), keys)
	requireWrongDBBootRefused(t, kekFenceSQLiteConfig(filepath.Join(dir, "wrong.db"), keys), keys, pending)
}

// TestBoot_PendingDEKOnFreshlyMigratedWrongDatabaseRefused_Postgres: the same
// on PostgreSQL, with the default key_dir_lock and with key_dir_lock: database
// (whose recordKeyDirLockMode row is written before initializeEncryption too).
func TestBoot_PendingDEKOnFreshlyMigratedWrongDatabaseRefused_Postgres(t *testing.T) {
	for _, mode := range []string{"", config.KeyDirLockDatabase} {
		t.Run("key_dir_lock="+mode, func(t *testing.T) {
			base := adminPgTestDSN(t)
			keys := t.TempDir()
			right := dekEpochReplicaConfig(adminPgIsolatedDatabaseDSN(t, base), keys)
			wrong := dekEpochReplicaConfig(adminPgIsolatedDatabaseDSN(t, base), keys)
			right.Storage.Encryption.KeyDirLock = mode
			wrong.Storage.Encryption.KeyDirLock = mode
			pending := pendingDEKKeyDir(t, right, keys)
			requireWrongDBBootRefused(t, wrong, keys, pending)
		})
	}
}
