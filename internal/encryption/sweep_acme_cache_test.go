package encryption

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSweepACMECache_RotatedEntriesOpenUnderNewDEK: a DEK rotation re-encrypts
// every ACME cache entry (ADR-126 PR-11) under the new DEK with the same
// directory- and name-bound AAD, and the pre-commit verifier opens them.
// Without the sweep the account key and certificate keys would stay under the
// retired DEK and every replica would re-register and re-issue.
func TestSweepACMECache_RotatedEntriesOpenUnderNewDEK(t *testing.T) {
	db := newTestDB(t)
	oldSvc, _ := newTestService(t, "old-passphrase")
	newSvc, _ := newTestService(t, "new-passphrase")

	const dir = "4f2c"
	for _, name := range []string{"acme_account+key", "demo.keyorix.com"} {
		env, _, err := oldSvc.EncryptSecretWithAAD([]byte("pem:"+name), ACMECacheAAD(dir, name))
		require.NoError(t, err)
		require.NoError(t, db.Create(&models.ACMECacheEntry{DirectoryID: dir, Name: name, DirectoryHost: "ca.example", DataEnc: env}).Error)
	}

	swept, err := sweepACMECache(db, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), false)
	require.NoError(t, err)
	assert.Equal(t, 2, swept)

	var got models.ACMECacheEntry
	require.NoError(t, db.First(&got, "directory_id = ? AND name = ?", dir, "demo.keyorix.com").Error)
	plain, err := newSvc.DecryptSecretWithAAD(got.DataEnc, ACMECacheAAD(dir, "demo.keyorix.com"))
	require.NoError(t, err)
	assert.Equal(t, "pem:demo.keyorix.com", string(plain))
	_, err = oldSvc.DecryptSecretWithAAD(got.DataEnc, ACMECacheAAD(dir, "demo.keyorix.com"))
	assert.Error(t, err, "after the sweep the old DEK must no longer open the entry")
	_, err = newSvc.DecryptSecretWithAAD(got.DataEnc, ACMECacheAAD(dir, "other.keyorix.com"))
	assert.Error(t, err, "the AAD binds the entry to its name")
	_, err = newSvc.DecryptSecretWithAAD(got.DataEnc, ACMECacheAAD("9e01", "demo.keyorix.com"))
	assert.Error(t, err, "the AAD binds the entry to its directory")

	batch, last, err := readSweptACMECache(db, 0, sweepBatchSize)
	require.NoError(t, err)
	require.Len(t, batch, 2)
	for _, c := range batch {
		require.NoError(t, openSwept(newSvc.encryptionService, c))
	}
	batch, last2, err := readSweptACMECache(db, last, sweepBatchSize)
	require.NoError(t, err)
	assert.Empty(t, batch)
	assert.Zero(t, last2, "the second page is empty, so the verifier stops")
}

// TestSweepACMECache_NonAADEnvelopeRefused: the column is AAD-bound from its
// first write, so an envelope without an AAD version stops the rotation.
func TestSweepACMECache_NonAADEnvelopeRefused(t *testing.T) {
	db := newTestDB(t)
	oldSvc, _ := newTestService(t, "old-passphrase")
	newSvc, _ := newTestService(t, "new-passphrase")
	env, _, err := oldSvc.EncryptSecret([]byte("pem"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.ACMECacheEntry{DirectoryID: "d", Name: "acme_account+key", DirectoryHost: "h", DataEnc: env}).Error)

	_, err = sweepACMECache(db, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), false)
	require.ErrorContains(t, err, "declares no AAD version")
}
