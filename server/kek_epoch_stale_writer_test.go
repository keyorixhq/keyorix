package main

// kek_epoch_stale_writer_test.go: #4992, REVIEW-5040-DEEP-1 F1. The KEK epoch
// refuses a server on the pre-rotate-kek key files at start; the key commands
// must refuse that host too. `admin encryption rotate` there used to run: it
// swept the database to a new DEK under the OLD KEK, after which the stale key
// set was refused for its KEK, the current one for its DEK, and rotate-kek from
// either for its KEK epoch, so no key set could start without hand-written SQL.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func kekFenceMetadata(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	var rows []models.SystemMetadata
	require.NoError(t, db.Find(&rows).Error)
	m := map[string]string{}
	for _, r := range rows {
		m[r.Key] = r.Value
	}
	return m
}

func TestKEKEpoch_DEKRotateOnStaleKEKHostRefused(t *testing.T) {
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
	metaBefore := kekFenceMetadata(t, db)
	var versionsBefore []models.SecretVersion
	require.NoError(t, db.Order("id").Find(&versionsBefore).Error)

	// The stale host: the pre-rotation key files and passphrase.
	kekFenceCopyKeyDir(t, oldKeys, keys)
	err = encryptionops.RotateWithConfig(cfg, true, false, crypto.PassphraseSource{})
	if err == nil {
		t.Fatalf("DEK rotate ran on a host with the pre-rotate-kek key files: the database is now under a DEK only the old KEK " +
			"wraps, so neither key set starts (#4992, REVIEW-5040-DEEP-1 F1)")
	}
	require.True(t, errors.Is(err, encryption.ErrKEKEpochMismatch), "refused for the KEK epoch, got: %v", err)
	require.Contains(t, err.Error(), "copy the current key files", "the refusal names the fix")
	t.Logf("stale host's rotate refused: %v", err)
	require.Equal(t, metaBefore, kekFenceMetadata(t, db), "a refused rotate changed system_metadata (dek.epoch, kek.epoch, markers)")
	var versionsAfter []models.SecretVersion
	require.NoError(t, db.Order("id").Find(&versionsAfter).Error)
	require.Equal(t, versionsBefore, versionsAfter, "a refused rotate re-encrypted secret versions")

	// The current key set still starts.
	kekFenceCopyKeyDir(t, newKeys, keys)
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceNewPassphrase)
	cur, err := initializeEncryption(cfg, nil)
	require.NoError(t, err, "the server on the current key set must start")
	cur.Shutdown()
}
