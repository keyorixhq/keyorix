package core

// login_gate_postgres_worlds_test.go — PG-FAULT-PARITY-1 item 2. The expiry-gate
// fault sweeps (login_expiry_gate_fault_sweep_test.go, mfa_..., webauthn_...,
// login_expiry_gate_owed_rows_sweep_test.go) inject their faults through the
// storage wrapper, which does not care what database is under it. Their worlds
// were SQLite only; these are the same worlds over a migrated Postgres database
// (pgMigratedDatabaseDSN, a clone of a template built once), one fresh database
// per world, so the sweeps run on the dialect the pilot runs on. Every factory
// skips (pgTestDSN) when KEYORIX_TEST_PG_DSN is unset.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// openMigratedPostgresWorld is an empty production-schema Postgres database.
func openMigratedPostgresWorld(t *testing.T) *gorm.DB {
	t.Helper()
	return pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t)))
}

// newLockoutTestCorePostgres is newLockoutTestCore over Postgres: the same user
// "alice", clock and lockout policy.
func newLockoutTestCorePostgres(t *testing.T, enabled bool) (*KeyorixCore, *gorm.DB, *time.Time) {
	t.Helper()
	db := openMigratedPostgresWorld(t)
	hash, err := bcrypt.GenerateFromPassword([]byte(lockoutTestPassword), int(bcryptCost.Load()))
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.User{ID: 1, Username: "alice", UsernameFolded: "alice", PasswordHash: string(hash), AccountState: AccountActive}).Error)

	clock := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	c := &KeyorixCore{storage: store.NewLocalStorage(db), now: func() time.Time { return clock }, passwordPolicy: DefaultPasswordPolicy()}
	if enabled {
		c.SetLoginLockoutPolicy(LoginLockoutPolicy{Enabled: true, MaxAttempts: 3, Window: 15 * time.Minute, BaseCooldown: 5 * time.Minute, MaxCooldown: time.Hour})
	}
	return c, db, &clock
}

// newMFATestCorePostgresMigrated is newMFATestCore over a migrated Postgres
// database. (newMFATestCorePostgres migrates a fresh schema with AutoMigrate on
// every call, which a sweep of hundreds of worlds cannot afford.)
func newMFATestCorePostgresMigrated(t *testing.T) (*KeyorixCore, *gorm.DB, time.Time) {
	t.Helper()
	return newMFATestCoreOn(t, openMigratedPostgresWorld(t))
}

// newWebAuthnSpecTestCorePostgres is newWebAuthnSpecTestCore over a migrated
// Postgres database.
func newWebAuthnSpecTestCorePostgres(t *testing.T) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	return newWebAuthnSpecTestCoreOn(t, openMigratedPostgresWorld(t))
}
