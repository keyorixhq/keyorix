package main

// kek_epoch_stale_replica_test.go: #4992. After `admin encryption rotate-kek`
// a server that still holds the pre-rotation key files and the old passphrase
// opens the same DEK, so the DEK epoch lets it start. Its audit-checkpoint key
// is the OLD KEK's, so its first checkpoint tick re-signs the audit
// verification state under the old key and every replica on the new key set
// then reads `audit verify` as BROKEN (sticky). Such a server must be refused at
// start, before it signs anything, with a message that names the fix.
//
// This file is the SQLite shape (one host: a key directory rolled back to its
// pre-rotation copy, the old passphrase restored with it).
// kek_epoch_cross_replica_postgres_test.go is the two-replica PostgreSQL shape.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	kekFenceOldPassphrase = "kek-fence-old-passphrase"
	kekFenceNewPassphrase = "kek-fence-new-passphrase"
)

// kekFenceSQLiteConfig is a SQLite config with absolute key paths under keyDir.
func kekFenceSQLiteConfig(dbPath, keyDir string) *config.Config {
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = dbPath
	cfg.Storage.Encryption.Enabled = true
	cfg.Storage.Encryption.DEKPath = filepath.Join(keyDir, "dek.key")
	cfg.Storage.Encryption.SaltPath = filepath.Join(keyDir, "kek.salt")
	return cfg
}

// kekFenceMigrate creates the full schema for cfg's database.
func kekFenceMigrate(t *testing.T, cfg *config.Config) {
	t.Helper()
	st, err := appstorage.NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err, "migrate schema")
	if c, ok := st.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

// kekFenceCopyKeyDir copies every regular file of from (dek.key, kek.salt,
// keyset.manifest.json) into to, replacing what is there: the operator's
// "same keys on every replica" step, or a rollback to an old key Secret.
func kekFenceCopyKeyDir(t *testing.T, from, to string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(to, 0o700))
	entries, err := os.ReadDir(from)
	require.NoError(t, err)
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, e.Name()))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(to, e.Name()), b, 0o600))
	}
}

// kekFenceAuditSnapshot is what a stale replica must not change: the audit
// checkpoints and the signed verification state and high-water mark.
type kekFenceAuditSnapshot struct {
	checkpoints int64
	latestCkpt  uint
	state       string
	highWater   string
}

func kekFenceSnapshot(t *testing.T, db *gorm.DB) kekFenceAuditSnapshot {
	t.Helper()
	var s kekFenceAuditSnapshot
	require.NoError(t, db.Model(&models.AuditCheckpoint{}).Count(&s.checkpoints).Error)
	var cps []models.AuditCheckpoint
	require.NoError(t, db.Order("id DESC").Limit(1).Find(&cps).Error)
	if len(cps) == 1 {
		s.latestCkpt = cps[0].ID
	}
	for key, dst := range map[string]*string{"audit_verification_state": &s.state, "audit_checkpoint_highwater": &s.highWater} {
		var rows []models.SystemMetadata
		require.NoError(t, db.Where("key = ?", key).Limit(1).Find(&rows).Error)
		if len(rows) == 1 {
			*dst = rows[0].Value
		}
	}
	return s
}

// requireKEKFenceRefusal checks a stale replica's start refusal: it names the
// KEK change as the cause and the fix (copy the current key files, restart).
func requireKEKFenceRefusal(t *testing.T, err error) {
	t.Helper()
	msg := err.Error()
	for _, want := range []string{"KEK", "rotate-kek", "kek.salt", "copy", "restart"} {
		require.Contains(t, msg, want, "the refusal must name the cause and the fix")
	}
	require.NotContains(t, msg, "DEK epoch is", "refused by the DEK fence, not the KEK fence")
}

// TestKEKEpoch_SQLiteRolledBackKeyDirRefusedAfterRotateKEK: rotate-kek on a
// SQLite install, then the key directory and passphrase are rolled back to the
// pre-rotation ones (a config-management revert, a restored volume snapshot).
// The server must refuse to start and leave the audit state alone; with the
// current key files and passphrase it starts.
func TestKEKEpoch_SQLiteRolledBackKeyDirRefusedAfterRotateKEK(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	require.NoError(t, os.MkdirAll(keys, 0o700))
	cfg := kekFenceSQLiteConfig(filepath.Join(dir, "secrets.db"), keys)
	kekFenceMigrate(t, cfg)
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceOldPassphrase)

	first, err := initializeEncryption(cfg, nil)
	require.NoError(t, err, "first boot")
	first.Shutdown()

	oldKeys := filepath.Join(dir, "keys-before-rotation")
	kekFenceCopyKeyDir(t, keys, oldKeys)

	t.Setenv(encryptionops.NewMasterPassphraseEnvVar, kekFenceNewPassphrase)
	require.NoError(t, encryptionops.RotateKEKWithConfig(cfg, true, crypto.PassphraseSource{}, crypto.PassphraseSource{}), "rotate-kek")
	newKeys := filepath.Join(dir, "keys-after-rotation")
	kekFenceCopyKeyDir(t, keys, newKeys)

	db := openTestSecretsDB(t, dir)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	before := kekFenceSnapshot(t, db)
	require.NotEmpty(t, before.state, "fixture: rotate-kek carried the audit verification state over, so a stale write would change it")

	// Roll back: the old key files and the old passphrase.
	kekFenceCopyKeyDir(t, oldKeys, keys)
	stale, err := initializeEncryption(cfg, nil)
	if err == nil {
		stale.Shutdown()
		t.Fatalf("a server on the pre-rotation key files and passphrase started after rotate-kek; its first audit checkpoint " +
			"re-signs the verification state under the old audit key and every server on the new key set reads audit verify as BROKEN (#4992)")
	}
	requireKEKFenceRefusal(t, err)
	t.Logf("stale key directory refused: %v", err)
	require.Equal(t, before, kekFenceSnapshot(t, db), "a refused server wrote audit checkpoint or verification state")

	// The fix the message names: the current key files and passphrase.
	kekFenceCopyKeyDir(t, newKeys, keys)
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceNewPassphrase)
	cur, err := initializeEncryption(cfg, nil)
	require.NoError(t, err, "the server on the current key set must start")
	cur.Shutdown()
}
