package main

// KEYS-VERIFY-FIX-1 (INFOSEC-KEYS-VERIFY-1 S2): the refusal to generate a DEK
// over a database that is already in use (an empty or unmounted key directory)
// is something only an operator can fix, so it exits 78. The shipped systemd
// unit (deploy/edge/keyorix-server.service, RestartPreventExitStatus=78) then
// stays failed instead of restarting into the same refusal every 30 s. A
// database the check cannot read stays retryable.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

func TestRefuseKeyGenerationOverEncryptedData_RefusalIsOperatorFix(t *testing.T) {
	cases := []struct {
		name string
		seed func(t *testing.T, db *gorm.DB)
	}{
		{"recorded DEK epoch", func(t *testing.T, db *gorm.DB) {
			row := models.SystemMetadata{Key: encryption.DEKEpochMetadataKey, Value: "epoch", UpdatedAt: time.Now().UTC()}
			require.NoError(t, db.Create(&row).Error)
		}},
		{"encrypted secret version", func(t *testing.T, db *gorm.DB) {
			row := models.SecretVersion{SecretNodeID: 1, VersionNumber: 1, EncryptedValue: []byte("ciphertext")}
			require.NoError(t, db.Create(&row).Error)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "m.db"), 1)
			fuzzworld.Bootstrap(t, db)
			tc.seed(t, db)
			err := refuseKeyGenerationOverEncryptedDataIn(db, "dek.key")
			require.Error(t, err)
			require.Equal(t, exitOperatorFix, bootExitCode(err), "refusal %q must exit 78, not restart-loop", err)
		})
	}

	t.Run("unreadable database stays retryable", func(t *testing.T) {
		err := refuseKeyGenerationOverEncryptedDataIn(closedBootstrappedDB(t), "dek.key")
		require.Error(t, err)
		require.NotEqual(t, exitOperatorFix, bootExitCode(err), "a database the check cannot read may come back: %v", err)
	})
}

// The same through the real start entry point (default lock mode, SQLite): the
// exit status main() would use for the F8 refusal is 78.
func TestDefaultKeyDirLock_EmptyKeyDirOnUsedDatabaseExitsOperatorFix(t *testing.T) {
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
	svc, err := initializeEncryption(kekFenceSQLiteConfig(dbPath, empty), nil)
	if svc != nil {
		svc.Shutdown()
	}
	require.ErrorContains(t, err, "refusing to generate a new DEK")
	require.Equal(t, exitOperatorFix, bootExitCode(err), "refusal %q must exit 78", err)
}
