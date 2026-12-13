package encryption

// api_client_secret_aad_sweep_test.go (KEY-HYGIENE-1 F9): a DEK rotation seals
// api_clients.encrypted_client_secret bound to the row's ClientID. Only the
// Service API (present before the change) is used, so this test also runs
// against the code from before it.

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// clientSecretAADLiteral spells APIClientSecretAAD out, so the test does not
// depend on the helper it checks.
func clientSecretAADLiteral(clientID string) []byte {
	return []byte("keyorix:apiclient:v1:" + clientID)
}

// TestAPIClientSecretSweep_LegacyRowResealedWithClientIDAAD: a row written
// without AAD (old installs) is re-sealed by the rotation's sweep with
// AAD = ClientID; it decrypts under its own ClientID only, and the sweep counts
// it as a legacy upgrade.
func TestAPIClientSecretSweep_LegacyRowResealedWithClientIDAAD(t *testing.T) {
	svc, _ := newTestService(t, "client-secret-aad-pass")
	db := newTestDB(t)
	enc, meta, err := svc.EncryptSecret([]byte("legacy-client-secret"))
	require.NoError(t, err)
	row := &models.APIClient{Name: "legacy", ClientID: "cid-a", ClientSecret: "h", EncryptedClientSecret: enc, ClientSecretMetadata: models.JSON(meta)}
	require.NoError(t, db.Create(row).Error)

	res, err := svc.RotateDEKWithSweep("client-secret-aad-pass", db)
	require.NoError(t, err)
	require.Equal(t, 1, res.APIClientsSwept)

	var stored models.APIClient
	require.NoError(t, db.First(&stored, row.ID).Error)
	ed, err := DeserializeEncryptedData(stored.EncryptedClientSecret)
	require.NoError(t, err)
	require.NotEmpty(t, ed.Metadata.AADVersion, "the sweep left the client secret without AAD: it can be moved to another client's row")
	require.GreaterOrEqual(t, res.LegacyAADUpgraded, 1, "the legacy client secret is not counted as upgraded")

	got, err := svc.DecryptSecretWithAAD(stored.EncryptedClientSecret, clientSecretAADLiteral("cid-a"))
	require.NoError(t, err)
	require.Equal(t, "legacy-client-secret", string(got))
	_, err = svc.DecryptSecretWithAAD(stored.EncryptedClientSecret, clientSecretAADLiteral("cid-b"))
	require.Error(t, err, "the client secret decrypts under another client's ClientID")
}

// TestAPIClientSecretSweep_TransplantedSecretRefused: a DB-write attacker
// copies client A's sealed secret onto client B's row. The next rotation's
// sweep must refuse that row (it does not decrypt under B's ClientID) instead
// of re-sealing it as B's.
func TestAPIClientSecretSweep_TransplantedSecretRefused(t *testing.T) {
	svc, _ := newTestService(t, "client-secret-aad-pass")
	db := newTestDB(t)
	enc, meta, err := svc.EncryptSecret([]byte("client-a-secret"))
	require.NoError(t, err)
	a := &models.APIClient{Name: "a", ClientID: "cid-a", ClientSecret: "ha", EncryptedClientSecret: enc, ClientSecretMetadata: models.JSON(meta)}
	b := &models.APIClient{Name: "b", ClientID: "cid-b", ClientSecret: "hb"}
	require.NoError(t, db.Create(a).Error)
	require.NoError(t, db.Create(b).Error)
	_, err = svc.RotateDEKWithSweep("client-secret-aad-pass", db)
	require.NoError(t, err)

	var sealedA models.APIClient
	require.NoError(t, db.First(&sealedA, a.ID).Error)
	require.NoError(t, db.Model(&models.APIClient{}).Where("id = ?", b.ID).Updates(map[string]any{
		"encrypted_client_secret": sealedA.EncryptedClientSecret,
		"client_secret_metadata":  sealedA.ClientSecretMetadata,
	}).Error)

	_, err = svc.RotateDEKWithSweep("client-secret-aad-pass", db)
	require.Error(t, err, "the sweep re-sealed client A's secret as client B's")
	require.Contains(t, err.Error(), fmt.Sprintf("failed to decrypt api_client id=%d", b.ID))
}
