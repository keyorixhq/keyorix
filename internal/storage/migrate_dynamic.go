package storage

// migrateDatabase steps for dynamic secrets.
// Called in order from migrateDatabase (factory.go); see the step lists there.

import (
	"fmt"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// createDynamicSecretTables is one of migrateDatabase's ordered steps (factory.go).
func createDynamicSecretTables(db *gorm.DB, exec func(string) error, dynConfigExists, dynLeaseExists bool) error {
	// Create the dynamic-secrets tables if missing (ADR-035, additive); otherwise add
	// only the newer max-TTL column via the Migrator (same pgx hazard — never
	// full-AutoMigrate an existing table here).
	if !dynConfigExists {
		if err := db.AutoMigrate(&models.DynamicSecretConfig{}); err != nil {
			return fmt.Errorf("failed to migrate dynamic_secret_configs table: %w", err)
		}
	} else {
		m := db.Migrator()
		if !m.HasColumn(&models.DynamicSecretConfig{}, "MaxTTLSeconds") {
			if err := m.AddColumn(&models.DynamicSecretConfig{}, "MaxTTLSeconds"); err != nil {
				return fmt.Errorf("failed to add dynamic_secret_configs.max_ttl_seconds column: %w", err)
			}
		}
		// Data classification (ISO A.5.12). Additive ("" = unclassified).
		if tableExists(db, "dynamic_secret_configs") && !columnExists(db, "dynamic_secret_configs", "classification") {
			if err := exec("ALTER TABLE dynamic_secret_configs ADD COLUMN classification TEXT DEFAULT ''"); err != nil {
				return err
			}
		}
		// Companion index (models.DynamicSecretConfig.Classification is `gorm:"index"`);
		// this whole branch only runs when dynamic_secret_configs already existed (the
		// upgrade path — a fresh install's AutoMigrate call below already creates the
		// index), so it's safe to run unconditionally here rather than nesting inside
		// the ALTER guard above — see the secret_nodes.classification comment for why.
		if err := exec("CREATE INDEX IF NOT EXISTS idx_dynamic_secret_configs_classification ON dynamic_secret_configs (classification)"); err != nil {
			return err
		}
		// Disabled (#369): refuses new leases once the owning project is soft-deleted.
		// Additive (defaults false = every pre-existing config stays enabled).
		if !m.HasColumn(&models.DynamicSecretConfig{}, "Disabled") {
			if err := m.AddColumn(&models.DynamicSecretConfig{}, "Disabled"); err != nil {
				return fmt.Errorf("failed to add dynamic_secret_configs.disabled column: %w", err)
			}
		}
	}
	if !dynLeaseExists {
		if err := db.AutoMigrate(&models.DynamicSecretLease{}); err != nil {
			return fmt.Errorf("failed to migrate dynamic_secret_leases table: %w", err)
		}
	} else {
		if err := addDynamicLeaseIssuerColumns(db, exec); err != nil {
			return err
		}
		if err := clearRevokedLeaseCredentials(exec); err != nil {
			return err
		}
	}
	// At most one dynamic-secret config may exist per (project, environment, name)
	// (#462), matching DynamicSecretConfig's own doc comment. The struct carries no
	// unique-index tag (same reason as the max-TTL/Disabled columns above: this table
	// is never re-AutoMigrated once it exists), so the index must be created
	// explicitly here to also reach pre-existing databases. Close the gap at the DB
	// layer regardless of whether the table pre-existed.
	if tableExists(db, "dynamic_secret_configs") {
		if err := ensureDynamicSecretConfigNameIndex(db); err != nil {
			return err
		}
	}
	return nil
}

// addDynamicLeaseIssuerColumns adds the lease issuer columns (ADR-061 Amendment 1
// §4, schema epoch 17) to an existing dynamic_secret_leases table. Nullable, no
// backfill: a lease that predates them has no recorded issuer, so revoke-own
// refuses it (the safe direction) and secrets.write holders revoke it as before.
// Migrator().AddColumn so the type matches a fresh install (bigint on Postgres,
// INTEGER on SQLite), as for machine_identity_credentials.issued_by_credential_id.
func addDynamicLeaseIssuerColumns(db *gorm.DB, exec func(string) error) error {
	m := db.Migrator()
	for _, field := range []string{"IssuedByUserID", "IssuedByMachineIdentityID"} {
		if !m.HasColumn(&models.DynamicSecretLease{}, field) {
			if err := m.AddColumn(&models.DynamicSecretLease{}, field); err != nil {
				return fmt.Errorf("failed to add dynamic_secret_leases.%s column: %w", field, err)
			}
		}
	}
	if err := exec("CREATE INDEX IF NOT EXISTS idx_dynamic_secret_leases_issued_by_machine_identity_id ON dynamic_secret_leases (issued_by_machine_identity_id)"); err != nil {
		return err
	}
	// Schema epoch 18: the offboarding view lists a user's live leases.
	return exec("CREATE INDEX IF NOT EXISTS idx_dynamic_secret_leases_issued_by_user_id ON dynamic_secret_leases (issued_by_user_id)")
}

// clearRevokedLeaseCredentials empties credential_enc and credential_meta of every
// lease already in status "revoked" (ENV-PURGE-REFS-1 item 3, REGRESS-1 F-1).
// RecordDynamicSecretLeaseRevocation clears both in the revoking statement (F6,
// FABLE-INFOSEC-DATA-1), but a lease revoked by an older binary kept its issued
// password, and backups and key sweeps carried it. Nothing reads the credential of
// a revoked lease (a retry revokes by role_name), so the step only removes data.
//
// Idempotent: the WHERE clause matches nothing once the rows are clean, so every
// later boot is a no-op. Safe during a rolling upgrade: it touches only rows whose
// status is already terminal, a node on the older binary never reads them, and a
// lease that an older node revokes after this step keeps its credential until the
// next boot of an upgraded node runs the step again. revoke_failed leases are left
// as they are (outside this item's scope; the runtime clears them when it records
// the status).
func clearRevokedLeaseCredentials(exec func(string) error) error {
	if err := exec("UPDATE dynamic_secret_leases SET credential_enc = NULL, credential_meta = NULL " +
		"WHERE status = 'revoked' AND (credential_enc IS NOT NULL OR credential_meta IS NOT NULL)"); err != nil {
		return fmt.Errorf("failed to clear credentials of revoked dynamic_secret_leases: %w", err)
	}
	return nil
}
