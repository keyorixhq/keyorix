package encryption

// upgrade_auth_aad_legacy_rows_test.go (KEY-HYGIENE-TAILS-1 item 3): the
// legacy password_resets rows a database carried into v0.97.0, and whether
// `admin encryption upgrade-aad` binds them to their row.
//
// Which legacy rows can exist (git grep over every release tag): from v0.1.0
// to v0.91.0, `auth-encryption migrate` encrypted password_resets.token into
// encrypted_token without AAD before v0.89.0 (PasswordResetTokenAAD). v0.97.0
// has no migration that clears them, so a database that went through those
// releases may still hold such rows. The fixture below is one, written the way
// the old migrate wrote it. The same migrate also wrote api_clients and
// api_tokens rows without AAD; #2541 (ADR-113) dropped both tables, and
// upgrade-aad refuses a database that still has them
// (TestRotation_RefusesUnmigratedLegacyServiceAccountTables).

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// TestUpgradeAuthAAD_BindsLegacyPasswordResetRows: upgrade-aad binds a legacy
// password_resets token to its owner under the same DEK, and a second run is a
// no-op upgrade. Before, upgrade-aad left the row in the no-AAD form (only a
// DEK rotation's sweep bound it).
func TestUpgradeAuthAAD_BindsLegacyPasswordResetRows(t *testing.T) {
	db := newTestDB(t)
	svc, _ := newTestService(t, "test-passphrase")

	resetEnc, resetMeta, err := svc.EncryptSecret([]byte("legacy-reset-token"))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.PasswordReset{UserID: 9, Token: "hash-r", EncryptedToken: resetEnc, TokenMetadata: resetMeta}).Error)

	keyVersion := svc.GetKeyVersion()
	result, err := svc.UpgradeAuthAAD(db)
	require.NoError(t, err)
	require.Equal(t, keyVersion, svc.GetKeyVersion(), "upgrade-aad must not rotate the DEK")

	var reset models.PasswordReset
	require.NoError(t, db.First(&reset, "token = ?", "hash-r").Error)
	requireAADBound(t, reset.EncryptedToken, "password_resets.encrypted_token")
	got, err := svc.DecryptSecretWithAAD(reset.EncryptedToken, PasswordResetTokenAAD(9))
	require.NoError(t, err)
	require.Equal(t, "legacy-reset-token", string(got))
	_, err = svc.DecryptSecretWithAAD(reset.EncryptedToken, PasswordResetTokenAAD(10))
	require.Error(t, err, "the reset token must not open under another user's AAD after the upgrade")

	require.Equal(t, 1, result.AccountResetsSwept)
	require.Equal(t, 1, result.LegacyAADUpgraded)

	// Idempotent: a second run re-encrypts the same row, upgrades none.
	again, err := svc.UpgradeAuthAAD(db)
	require.NoError(t, err)
	require.Equal(t, 1, again.AccountResetsSwept)
	require.Equal(t, 0, again.LegacyAADUpgraded)
	require.NoError(t, db.First(&reset, "token = ?", "hash-r").Error)
	got, err = svc.DecryptSecretWithAAD(reset.EncryptedToken, PasswordResetTokenAAD(9))
	require.NoError(t, err)
	require.Equal(t, "legacy-reset-token", string(got))
}

// requireAADBound fails unless the stored ciphertext carries an AAD version,
// the field every sweep reads to tell a legacy (no-AAD) row from a bound one.
func requireAADBound(t *testing.T, stored []byte, column string) {
	t.Helper()
	enc, err := DeserializeEncryptedData(stored)
	require.NoError(t, err)
	require.NotEmpty(t, enc.Metadata.AADVersion, "%s is still in the legacy no-AAD form after upgrade-aad", column)
}
