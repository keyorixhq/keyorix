package encryption

// upgrade_auth_aad_api_rows_test.go (KEY-HYGIENE-TAILS-1 item 3): the
// api_tokens, api_clients and password_resets rows a database carried into
// v0.97.0, and whether `admin encryption upgrade-aad` binds them to their row.
//
// Which legacy rows can exist (git grep over every release tag): from v0.1.0
// to v0.91.0, `auth-encryption migrate` encrypted api_clients.client_secret
// into encrypted_client_secret with Service.EncryptSecret (no AAD: the secret
// was first bound to its client_id by KEY-HYGIENE-1, after v0.97.0), and
// api_tokens.token into encrypted_token, without AAD before 1da571111
// (2026-07-27, AUTH-CRYPTO-002), and password_resets.token into
// encrypted_token without AAD before v0.89.0 (PasswordResetTokenAAD). v0.97.0 has no writer of either column and no
// migration that clears them, so a database that went through those releases
// still holds such rows. The fixtures below are those rows, written the way
// the old migrate wrote them.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// TestUpgradeAuthAAD_BindsLegacyAPITokenAndClientRows: upgrade-aad binds a
// legacy api_clients secret to its client_id and a legacy api_tokens and
// password_resets token to its owner, under the same DEK, and a second run is a no-op upgrade. Before,
// upgrade-aad left all three rows in the no-AAD form (only a DEK rotation's sweep
// bound them).
func TestUpgradeAuthAAD_BindsLegacyAPITokenAndClientRows(t *testing.T) {
	db := newTestDB(t)
	svc, _ := newTestService(t, "test-passphrase")

	clientEnc, clientMeta, err := svc.EncryptSecret([]byte("legacy-client-secret"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.APIClient{Name: "legacy", ClientID: "client-legacy", ClientSecret: "hash-c", EncryptedClientSecret: clientEnc, ClientSecretMetadata: clientMeta}).Error)
	owner := uint(7)
	tokenEnc, tokenMeta, err := svc.EncryptSecret([]byte("legacy-api-token"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.APIToken{ClientID: 1, UserID: &owner, Token: "hash-t", EncryptedToken: tokenEnc, TokenMetadata: tokenMeta}).Error)

	resetEnc, resetMeta, err := svc.EncryptSecret([]byte("legacy-reset-token"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.PasswordReset{UserID: 9, Token: "hash-r", EncryptedToken: resetEnc, TokenMetadata: resetMeta}).Error)

	keyVersion := svc.GetKeyVersion()
	result, err := svc.UpgradeAuthAAD(db)
	require.NoError(t, err)
	require.Equal(t, keyVersion, svc.GetKeyVersion(), "upgrade-aad must not rotate the DEK")

	var client models.APIClient
	require.NoError(t, db.First(&client, "client_id = ?", "client-legacy").Error)
	var token models.APIToken
	require.NoError(t, db.First(&token, "token = ?", "hash-t").Error)
	requireAADBound(t, client.EncryptedClientSecret, "api_clients.encrypted_client_secret")
	requireAADBound(t, token.EncryptedToken, "api_tokens.encrypted_token")
	var reset models.PasswordReset
	require.NoError(t, db.First(&reset, "token = ?", "hash-r").Error)
	requireAADBound(t, reset.EncryptedToken, "password_resets.encrypted_token")
	got, err := svc.DecryptSecretWithAAD(reset.EncryptedToken, PasswordResetTokenAAD(9))
	require.NoError(t, err)
	require.Equal(t, "legacy-reset-token", string(got))

	got, err = svc.DecryptSecretWithAAD(client.EncryptedClientSecret, APIClientSecretAAD("client-legacy"))
	require.NoError(t, err)
	require.Equal(t, "legacy-client-secret", string(got))
	got, err = svc.DecryptSecretWithAAD(token.EncryptedToken, APITokenAAD(owner))
	require.NoError(t, err)
	require.Equal(t, "legacy-api-token", string(got))
	_, err = svc.DecryptSecretWithAAD(client.EncryptedClientSecret, APIClientSecretAAD("client-other"))
	require.Error(t, err, "the client secret must not open under another client's AAD after the upgrade")
	_, err = svc.DecryptSecretWithAAD(token.EncryptedToken, APITokenAAD(owner+1))
	require.Error(t, err, "the token must not open under another owner's AAD after the upgrade")

	require.Equal(t, 1, result.APIClientsSwept)
	require.Equal(t, 1, result.APITokensSwept)
	require.Equal(t, 1, result.AccountResetsSwept)
	require.Equal(t, 3, result.LegacyAADUpgraded)

	// Idempotent: a second run re-encrypts the same rows, upgrades none.
	again, err := svc.UpgradeAuthAAD(db)
	require.NoError(t, err)
	require.Equal(t, 1, again.APIClientsSwept)
	require.Equal(t, 1, again.APITokensSwept)
	require.Equal(t, 1, again.AccountResetsSwept)
	require.Equal(t, 0, again.LegacyAADUpgraded)
	require.NoError(t, db.First(&client, "client_id = ?", "client-legacy").Error)
	got, err = svc.DecryptSecretWithAAD(client.EncryptedClientSecret, APIClientSecretAAD("client-legacy"))
	require.NoError(t, err)
	require.Equal(t, "legacy-client-secret", string(got))
}

// requireAADBound fails unless the stored ciphertext carries an AAD version,
// the field every sweep reads to tell a legacy (no-AAD) row from a bound one.
func requireAADBound(t *testing.T, stored []byte, column string) {
	t.Helper()
	enc, err := DeserializeEncryptedData(stored)
	require.NoError(t, err)
	require.NotEmpty(t, enc.Metadata.AADVersion, "%s is still in the legacy no-AAD form after upgrade-aad", column)
}
