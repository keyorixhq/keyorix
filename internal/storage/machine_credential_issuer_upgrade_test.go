package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestMachineCredentialIssuerUser_UpgradeKeepsExistingTokens: an install that
// predates machine_identity_credentials.issued_by_user_id (REDTEAM D-4, schema
// epoch 18) and already holds machine tokens gains the column and its index on
// the next boot. No backfill: every existing token keeps its data and has no
// issuer (NULL, shown as unknown and never attributed to anyone), a token
// written after the upgrade stores its issuer, and a second boot changes nothing.
func TestMachineCredentialIssuerUser_UpgradeKeepsExistingTokens(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "credissuer.db"))
	require.NoError(t, err)
	runMachineCredentialIssuerUpgrade(t, db)
}

// TestMachineCredentialIssuerUser_UpgradeKeepsExistingTokens_Postgres is the
// PostgreSQL twin. Skips without KEYORIX_TEST_PG_DSN.
func TestMachineCredentialIssuerUser_UpgradeKeepsExistingTokens_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	runMachineCredentialIssuerUpgrade(t, pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t))))
}

func runMachineCredentialIssuerUpgrade(t *testing.T, db *gorm.DB) {
	t.Helper()
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db), "initial fresh migration")
	require.True(t, columnExists(db, "machine_identity_credentials", "issued_by_user_id"),
		"premise: a fresh install has the column, or dropping it below proves nothing")

	// The schema of an install that predates the column, holding a token.
	require.NoError(t, db.Exec("DROP INDEX IF EXISTS idx_machine_identity_credentials_issued_by_user_id").Error)
	require.NoError(t, db.Exec("ALTER TABLE machine_identity_credentials DROP COLUMN issued_by_user_id").Error)
	require.False(t, columnExists(db, "machine_identity_credentials", "issued_by_user_id"))
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, db.Exec("INSERT INTO machine_identity_credentials (machine_identity_id, name, token_hash, token_prefix, revoked, created_at) VALUES (1, 'legacy', 'legacy-hash', 'kx_machine_legacy', ?, ?)",
		false, now).Error)

	require.True(t, tableExists(db, "machine_identity_credentials"), "premise: the fixture takes the existing-table path")
	require.NoError(t, f.migrateDatabase(db), "the upgrade must run cleanly on a database holding tokens")
	require.True(t, columnExists(db, "machine_identity_credentials", "issued_by_user_id"))
	require.True(t, indexExists(db, "idx_machine_identity_credentials_issued_by_user_id"))

	var legacy models.MachineIdentityCredential
	require.NoError(t, db.Where("token_hash = ?", "legacy-hash").First(&legacy).Error)
	assert.Nil(t, legacy.IssuedByUserID, "no backfill: a token that predates the column has no issuer")
	assert.Equal(t, "legacy", legacy.Name, "existing token data survives")

	uid := uint(5)
	fresh := &models.MachineIdentityCredential{MachineIdentityID: 1, Name: "after-upgrade", TokenHash: "fresh-hash",
		TokenPrefix: "kx_machine_fresh0", CreatedAt: now, IssuedByUserID: &uid}
	require.NoError(t, db.Create(fresh).Error)
	require.NoError(t, f.migrateDatabase(db), "a second boot is a no-op")
	var got models.MachineIdentityCredential
	require.NoError(t, db.Where("token_hash = ?", "fresh-hash").First(&got).Error)
	require.NotNil(t, got.IssuedByUserID)
	assert.Equal(t, uid, *got.IssuedByUserID, "the issuer survives a boot")
}
