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

// TestDynamicLeaseIssuer_UpgradeKeepsExistingLeases: an install that predates the
// lease issuer columns (ADR-061 Amendment 1 §4, schema epoch 17) and already holds
// leases gains both columns on its next boot. Every existing lease keeps its data
// and has no issuer (NULL, nobody's own: revoke-own refuses it), a lease written
// after the upgrade stores its issuer, and a second boot changes nothing.
func TestDynamicLeaseIssuer_UpgradeKeepsExistingLeases(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "leaseissuer.db"))
	require.NoError(t, err)
	runDynamicLeaseIssuerUpgrade(t, db)
}

// TestDynamicLeaseIssuer_UpgradeKeepsExistingLeases_Postgres is the PostgreSQL twin.
// Skips without KEYORIX_TEST_PG_DSN.
func TestDynamicLeaseIssuer_UpgradeKeepsExistingLeases_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	runDynamicLeaseIssuerUpgrade(t, pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t))))
}

func runDynamicLeaseIssuerUpgrade(t *testing.T, db *gorm.DB) {
	t.Helper()
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db), "initial fresh migration")
	for _, col := range []string{"issued_by_user_id", "issued_by_machine_identity_id"} {
		require.True(t, columnExists(db, "dynamic_secret_leases", col),
			"premise: a fresh install has %s, or dropping it below proves nothing", col)
	}

	// The schema of an install that predates the columns, holding leases.
	require.NoError(t, db.Exec("DROP INDEX IF EXISTS idx_dynamic_secret_leases_issued_by_machine_identity_id").Error)
	require.NoError(t, db.Exec("DROP INDEX IF EXISTS idx_dynamic_secret_leases_issued_by_user_id").Error) // epoch 18
	require.NoError(t, db.Exec("ALTER TABLE dynamic_secret_leases DROP COLUMN issued_by_machine_identity_id").Error)
	require.NoError(t, db.Exec("ALTER TABLE dynamic_secret_leases DROP COLUMN issued_by_user_id").Error)
	require.False(t, columnExists(db, "dynamic_secret_leases", "issued_by_user_id"))

	cfg := &models.DynamicSecretConfig{Name: "pg-ro", ProjectID: 1, EnvironmentID: 1, BackendType: "postgres"}
	require.NoError(t, db.Create(cfg).Error)
	now := time.Now().UTC().Truncate(time.Second)
	for i, lid := range []string{"legacy-active", "legacy-revoked"} {
		status := []string{"active", "revoked"}[i]
		require.NoError(t, db.Exec("INSERT INTO dynamic_secret_leases (config_id, lease_id, project_id, environment_id, role_name, status, issued_at, expires_at) VALUES (?, ?, 1, 1, ?, ?, ?, ?)",
			cfg.ID, lid, "role_"+lid, status, now, now.Add(time.Hour)).Error)
	}

	require.True(t, tableExists(db, "dynamic_secret_leases"), "premise: the fixture takes the existing-table path")
	require.NoError(t, f.migrateDatabase(db), "the upgrade must run cleanly on a database holding leases")
	require.True(t, columnExists(db, "dynamic_secret_leases", "issued_by_user_id"))
	require.True(t, columnExists(db, "dynamic_secret_leases", "issued_by_machine_identity_id"))
	require.True(t, indexExists(db, "idx_dynamic_secret_leases_issued_by_machine_identity_id"))
	require.True(t, indexExists(db, "idx_dynamic_secret_leases_issued_by_user_id"), "epoch 18: the offboarding view's index")

	var legacy []models.DynamicSecretLease
	require.NoError(t, db.Order("lease_id").Find(&legacy).Error)
	require.Len(t, legacy, 2, "no existing lease is lost")
	for _, l := range legacy {
		assert.Nil(t, l.IssuedByUserID, "%s: a lease that predates the columns has no user issuer", l.LeaseID)
		assert.Nil(t, l.IssuedByMachineIdentityID, "%s: and no machine issuer", l.LeaseID)
		assert.Equal(t, cfg.ID, l.ConfigID)
		assert.Equal(t, "role_"+l.LeaseID, l.RoleName, "existing lease data survives")
	}
	assert.Equal(t, "active", legacy[0].Status)

	mid := uint(7)
	fresh := &models.DynamicSecretLease{ConfigID: cfg.ID, LeaseID: "after-upgrade", ProjectID: 1, EnvironmentID: 1,
		Status: "active", IssuedAt: now, ExpiresAt: now.Add(time.Hour), IssuedByMachineIdentityID: &mid}
	require.NoError(t, db.Create(fresh).Error)
	require.NoError(t, f.migrateDatabase(db), "a second boot is a no-op")
	var got models.DynamicSecretLease
	require.NoError(t, db.Where("lease_id = ?", "after-upgrade").First(&got).Error)
	require.NotNil(t, got.IssuedByMachineIdentityID)
	assert.Equal(t, mid, *got.IssuedByMachineIdentityID, "the issuer survives a boot")
	assert.Nil(t, got.IssuedByUserID)
}
