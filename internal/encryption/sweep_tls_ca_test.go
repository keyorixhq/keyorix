package encryption

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSweepTLSCA_RotatedIssuerKeyOpensUnderNewDEK: a DEK rotation re-encrypts
// the private CA's issuer key (ADR-126 PR-4) under the new DEK with the same
// row-bound AAD, and the pre-commit verifier opens it. Without the sweep the
// key would stay under the retired DEK and private-ca would refuse to start.
func TestSweepTLSCA_RotatedIssuerKeyOpensUnderNewDEK(t *testing.T) {
	db := newTestDB(t)
	oldSvc, _ := newTestService(t, "old-passphrase")
	newSvc, _ := newTestService(t, "new-passphrase")

	root, issuer := []byte("root-der"), []byte("issuer-der")
	aad := TLSCAIssuerKeyAAD("active", root, issuer)
	env, _, err := oldSvc.EncryptSecretWithAAD([]byte("pkcs8-issuer-key"), aad)
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.TLSCA{ID: "active", RootCertDER: root, IssuerCertDER: issuer, IssuerKeyEnc: env, Names: `["localhost"]`, RootKeyMode: "export"}).Error)

	swept, err := sweepTLSCA(db, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), false)
	require.NoError(t, err)
	assert.Equal(t, 1, swept)

	var got models.TLSCA
	require.NoError(t, db.First(&got, "id = ?", "active").Error)
	plain, err := newSvc.DecryptSecretWithAAD(got.IssuerKeyEnc, aad)
	require.NoError(t, err)
	assert.Equal(t, "pkcs8-issuer-key", string(plain))
	_, err = oldSvc.DecryptSecretWithAAD(got.IssuerKeyEnc, aad)
	assert.Error(t, err, "after the sweep the old DEK must no longer open the issuer key")
	_, err = newSvc.DecryptSecretWithAAD(got.IssuerKeyEnc, TLSCAIssuerKeyAAD("active", root, []byte("other-issuer")))
	assert.Error(t, err, "the AAD binds the key to its certificates")

	batch, last, err := readSweptTLSCA(db, 0, sweepBatchSize)
	require.NoError(t, err)
	require.Len(t, batch, 1)
	require.NoError(t, openSwept(newSvc.encryptionService, batch[0]))
	batch, last2, err := readSweptTLSCA(db, last, sweepBatchSize)
	require.NoError(t, err)
	assert.Empty(t, batch)
	assert.Zero(t, last2, "the second page is empty, so the verifier stops")
}

// TestSweepTLSCA_NonAADEnvelopeRefused: the column is AAD-bound from its first
// write, so an envelope without an AAD version stops the rotation instead of
// being decrypted without AAD and laundered into a bound one.
func TestSweepTLSCA_NonAADEnvelopeRefused(t *testing.T) {
	db := newTestDB(t)
	oldSvc, _ := newTestService(t, "old-passphrase")
	newSvc, _ := newTestService(t, "new-passphrase")
	env, _, err := oldSvc.EncryptSecret([]byte("pkcs8-issuer-key"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.TLSCA{ID: "active", RootCertDER: []byte("r"), IssuerCertDER: []byte("i"), IssuerKeyEnc: env, Names: `[]`, RootKeyMode: "export"}).Error)

	_, err = sweepTLSCA(db, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), false)
	require.ErrorContains(t, err, "declares no AAD version")
}
