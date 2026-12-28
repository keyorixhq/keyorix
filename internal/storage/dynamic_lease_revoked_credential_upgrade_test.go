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

// TestRevokedLeaseCredential_UpgradeClearsIt (ENV-PURGE-REFS-1 item 3, REGRESS-1
// F-1): a lease revoked by a binary that predates F6 (FABLE-INFOSEC-DATA-1) still
// holds its issued password in credential_enc and credential_meta. The next boot
// empties both for every revoked lease and leaves every other lease as it was:
// an active lease keeps the credential its holder may still fetch, and a
// revoke_failed lease is outside the step. A second boot changes nothing, and a
// lease revoked after the first boot by a node still on the older binary (the
// rolling-upgrade case) is cleared by the next boot.
func TestRevokedLeaseCredential_UpgradeClearsIt(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "leasecred.db"))
	require.NoError(t, err)
	runRevokedLeaseCredentialUpgrade(t, db)
}

// TestRevokedLeaseCredential_UpgradeClearsIt_Postgres is the PostgreSQL twin.
// Skips without KEYORIX_TEST_PG_DSN.
func TestRevokedLeaseCredential_UpgradeClearsIt_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	runRevokedLeaseCredentialUpgrade(t, pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t))))
}

func runRevokedLeaseCredentialUpgrade(t *testing.T, db *gorm.DB) {
	t.Helper()
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db), "initial fresh migration")

	cfg := &models.DynamicSecretConfig{Name: "pg-ro", ProjectID: 1, EnvironmentID: 1, BackendType: "postgres"}
	require.NoError(t, db.Create(cfg).Error)
	now := time.Now().UTC().Truncate(time.Second)
	// Written as the older binary wrote them: a status update that kept the credential.
	insert := func(leaseID, status string) {
		t.Helper()
		require.NoError(t, db.Exec("INSERT INTO dynamic_secret_leases (config_id, lease_id, project_id, environment_id, role_name, "+
			"credential_enc, credential_meta, status, issued_at, expires_at) VALUES (?, ?, 1, 1, ?, ?, ?, ?, ?, ?)",
			cfg.ID, leaseID, "role_"+leaseID, []byte("ciphertext-"+leaseID), []byte("meta-"+leaseID), status, now, now.Add(time.Hour)).Error)
	}
	insert("legacy-revoked", "revoked")
	insert("legacy-active", "active")
	insert("legacy-revoke-failed", "revoke_failed")
	require.NoError(t, db.Exec("INSERT INTO dynamic_secret_leases (config_id, lease_id, project_id, environment_id, role_name, "+
		"credential_meta, status, issued_at, expires_at) VALUES (?, 'legacy-revoked-meta-only', 1, 1, 'r', ?, 'revoked', ?, ?)",
		cfg.ID, []byte("meta"), now, now.Add(time.Hour)).Error)

	require.True(t, tableExists(db, "dynamic_secret_leases"), "premise: the boot below takes the existing-table path")
	require.NoError(t, f.migrateDatabase(db), "the upgrade must run cleanly on a database holding leases")

	get := func(leaseID string) models.DynamicSecretLease {
		t.Helper()
		var l models.DynamicSecretLease
		require.NoError(t, db.Where("lease_id = ?", leaseID).First(&l).Error)
		return l
	}
	for _, id := range []string{"legacy-revoked", "legacy-revoked-meta-only"} {
		l := get(id)
		assert.Nil(t, l.CredentialEnc, "%s: a revoked lease keeps no issued credential", id)
		assert.Nil(t, l.CredentialMeta, "%s: nor its metadata", id)
		assert.Equal(t, "revoked", l.Status, "%s: the status is kept", id)
	}
	assert.Equal(t, "role_legacy-revoked", get("legacy-revoked").RoleName, "the rest of the row is kept")
	for _, id := range []string{"legacy-active", "legacy-revoke-failed"} {
		l := get(id)
		assert.Equal(t, []byte("ciphertext-"+id), l.CredentialEnc, "%s: not a revoked lease, left as it was", id)
		assert.Equal(t, []byte("meta-"+id), l.CredentialMeta, "%s", id)
	}

	// Rolling upgrade: a node still on the older binary revokes a lease after the
	// first upgraded boot, keeping the credential. The next boot clears it, and
	// changes nothing else.
	require.NoError(t, db.Exec("UPDATE dynamic_secret_leases SET status = 'revoked' WHERE lease_id = 'legacy-active'").Error)
	require.NoError(t, f.migrateDatabase(db), "a second boot runs cleanly")
	l := get("legacy-active")
	assert.Nil(t, l.CredentialEnc, "a lease revoked later by an older node is cleared at the next boot")
	assert.Nil(t, l.CredentialMeta)
	assert.Equal(t, []byte("ciphertext-legacy-revoke-failed"), get("legacy-revoke-failed").CredentialEnc)
	require.NoError(t, f.migrateDatabase(db), "a third boot is a no-op")
	var n int64
	require.NoError(t, db.Model(&models.DynamicSecretLease{}).Count(&n).Error)
	assert.EqualValues(t, 4, n, "no lease is lost")
}
