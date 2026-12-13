package encryption

// api_client_secret_aad_test.go (KEY-HYGIENE-1 F9): AuthEncryption's client
// secret methods bind to the ClientID and still read a legacy no-AAD row.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

func newClientSecretAuthEnc(t *testing.T) *AuthEncryption {
	t.Helper()
	db := newTestDB(t)
	ae := NewAuthEncryption(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir(), db)
	require.NoError(t, ae.Initialize("client-secret-aad-pass"))
	t.Cleanup(ae.Shutdown)
	return ae
}

// TestClientSecret_BoundToClientID: a sealed client secret decrypts under its
// own ClientID only.
func TestClientSecret_BoundToClientID(t *testing.T) {
	ae := newClientSecretAuthEnc(t)
	enc, meta, err := ae.EncryptClientSecret("client-a-secret", "cid-a")
	require.NoError(t, err)
	ed, err := DeserializeEncryptedData(enc)
	require.NoError(t, err)
	require.NotEmpty(t, ed.Metadata.AADVersion)

	got, err := ae.DecryptClientSecret(enc, meta, "cid-a")
	require.NoError(t, err)
	require.Equal(t, "client-a-secret", got)
	_, err = ae.DecryptClientSecret(enc, meta, "cid-b")
	require.Error(t, err, "client A's secret decrypts as client B's")
}

// TestClientSecret_LegacyRowReadThenResealed: a row from an old install (sealed
// without AAD) is still read, and the next rotation re-seals it bound to its
// ClientID, after which it still reads.
func TestClientSecret_LegacyRowReadThenResealed(t *testing.T) {
	ae := newClientSecretAuthEnc(t)
	enc, meta, err := ae.service.EncryptSecret([]byte("legacy-client-secret"))
	require.NoError(t, err)
	row := &models.APIClient{Name: "legacy", ClientID: "cid-legacy", ClientSecret: "h", EncryptedClientSecret: enc, ClientSecretMetadata: models.JSON(meta)}
	require.NoError(t, ae.db.Create(row).Error)

	got, err := ae.DecryptClientSecret(enc, meta, "cid-legacy")
	require.NoError(t, err, "a legacy no-AAD client secret is not readable any more")
	require.Equal(t, "legacy-client-secret", got)

	require.NoError(t, ae.RotateAuthEncryption("client-secret-aad-pass"))
	var stored models.APIClient
	require.NoError(t, ae.db.First(&stored, row.ID).Error)
	ed, err := DeserializeEncryptedData(stored.EncryptedClientSecret)
	require.NoError(t, err)
	require.NotEmpty(t, ed.Metadata.AADVersion, "the rotation did not re-seal the legacy row with AAD")
	got, err = ae.DecryptClientSecret(stored.EncryptedClientSecret, stored.ClientSecretMetadata, "cid-legacy")
	require.NoError(t, err)
	require.Equal(t, "legacy-client-secret", got)
	_, err = ae.DecryptClientSecret(stored.EncryptedClientSecret, stored.ClientSecretMetadata, "cid-other")
	require.Error(t, err)
}
