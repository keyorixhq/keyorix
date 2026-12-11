package admin

// FIX-AUDIT-OUTAGE-ADMIN-CLI-1 item 1 (G6, ADR-112 Amendment 9 rule 1): a
// recover-admin run whose admin.recover_admin row cannot be written grants
// nothing. Before the fix the reset committed first and the row was written
// after it, best effort, so an audit outage left a recovered admin account (a
// fresh one-time password, MFA, passkeys and sessions cleared) with a printed
// note and no row. The outage is a trigger in the database (setAuditOutage),
// on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestPerformRecoverAdmin_AuditOutage_GrantsNothing(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		store, dsn := newRecoverAdminTestStoreWithDSN(t)
		probe, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		t.Cleanup(func() { closeGormDB(probe) })
		recoverAdminAuditOutageCase(t, store, probe)
	})
	t.Run("postgres", func(t *testing.T) {
		require.NoError(t, i18n.InitializeForTesting())
		dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
		db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		t.Cleanup(func() { closeGormDB(db) })
		require.NoError(t, db.AutoMigrate(
			&models.User{}, &models.Role{}, &models.UserRole{},
			&models.Group{}, &models.GroupRole{}, &models.UserGroup{},
			&models.Project{}, &models.Environment{},
			&models.RecoveryKeyRecord{}, &models.Session{},
			&models.MFASecret{}, &models.MFARecoveryCode{}, &models.WebAuthnCredential{},
			&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.Notification{},
			&models.PasswordHistory{}, &models.PersonalAccessToken{},
		))
		recoverAdminAuditOutageCase(t, storelib.NewLocalStorage(db), db)
	})
}

// recoverAdminAuditOutageCase seeds a locked-out admin in store, refuses
// admin.recover_admin rows through probe (a second connection to the same
// database) and requires that recover-admin fails with the account exactly as
// it was; after the outage ends the same run succeeds and is recorded once.
func recoverAdminAuditOutageCase(t *testing.T, store storage.Storage, probe *gorm.DB) {
	ctx := context.Background()
	user := seedAdminUser(t, ctx, store, "admin-outage", "admin-outage@example.com", "OldPassw0rd!")
	rawKey := seedRecoveryKey(t, ctx, store)
	require.NoError(t, store.SetUserMFAEnabled(ctx, user.ID, true))
	require.NoError(t, store.CreateWebAuthnCredential(ctx, &models.WebAuthnCredential{
		UserID: user.ID, CredentialID: []byte("cred-outage"), Name: "Key", CreatedAt: time.Now(),
	}))
	sessExp := time.Now().Add(time.Hour)
	_, err := store.CreateSession(ctx, &models.Session{
		UserID: user.ID, SessionToken: "sess-outage", ExpiresAt: &sessExp, CreatedAt: time.Now(),
	})
	require.NoError(t, err)
	before, err := store.GetUser(ctx, user.ID)
	require.NoError(t, err)

	setAuditOutage(t, probe, "admin.recover_admin")
	out, _ := captureStdout(t, func() error {
		summary, err := performRecoverAdmin(ctx, store, fmt.Sprintf("%d", user.ID), rawKey, false)
		require.Error(t, err, "recover-admin must fail when its audit row cannot be written")
		require.Nil(t, summary, "no one-time password may be handed out without its audit row")
		return nil
	})
	require.NotContains(t, out, "note: could not record this recovery", "the outage must not be a printed note")

	after, err := store.GetUser(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, before.PasswordHash, after.PasswordHash, "the password was replaced without an audit row")
	require.Equal(t, before.AccountState, after.AccountState)
	require.Nil(t, after.OneTimePasswordExpiresAt)
	require.True(t, after.MFAEnabled, "MFA was cleared without an audit row")
	creds, err := store.ListWebAuthnCredentials(ctx, user.ID)
	require.NoError(t, err)
	require.Len(t, creds, 1, "passkeys were deleted without an audit row")
	tokens, err := store.ListSessionTokenHashesForUser(ctx, user.ID)
	require.NoError(t, err)
	require.Len(t, tokens, 1, "sessions were revoked without an audit row")
	require.Zero(t, countEventsOfType(t, probe, "admin.recover_admin"))

	clearAuditOutage(t, probe)
	summary, err := performRecoverAdmin(ctx, store, fmt.Sprintf("%d", user.ID), rawKey, false)
	require.NoError(t, err)
	require.NotEmpty(t, summary.oneTimePassword)
	require.Equal(t, int64(1), countEventsOfType(t, probe, "admin.recover_admin"))
}
