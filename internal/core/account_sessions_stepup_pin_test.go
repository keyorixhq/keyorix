package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestAdminRevokeUserSessions_DoesNotEndStepUpGrants_UndecidedADR135 pins an
// UNDECIDED behaviour, not a settled one.
//
// ADR-135 (session lifetime and step-up) leaves open whether an ADMIN force-logout
// (RevokeUserSessions) should also end the target's MFA step-up grants. Today it
// does not: the sessions are deleted, the step-up grants stay and keep satisfying
// GetActiveMFAStepUpGrant until their own expiry. Grants are keyed on the USER,
// not on a session, so a fresh login by that user inherits a still-open grant.
// This is a product decision (see NEEDS ADMIN in the STEPUP-CLEANUP-1 report),
// not a bug fix: this test exists so the decision is visible and so a later
// change to RevokeUserSessions cannot flip the behaviour silently.
//
// If the decision is "an admin force-logout ends the user's step-up grants",
// flip the final assertion in this test (and rename it) in the same change that
// makes RevokeUserSessions call DeleteMFAStepUpGrantsFor in its transaction.
func TestAdminRevokeUserSessions_DoesNotEndStepUpGrants_UndecidedADR135(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.Session{}, &models.AuditEvent{}, &models.Role{}, &models.Permission{}, &models.RolePermission{}, &models.UserRole{}, &models.Group{}, &models.UserGroup{}, &models.GroupRole{},
		&models.Project{}, &models.Environment{}, &models.MFAStepUpGrant{}, &models.PendingAuditEvent{}))
	c := &KeyorixCore{storage: store.NewLocalStorage(db), now: time.Now}
	ctx := context.Background()

	require.NoError(t, db.Create(&models.User{ID: 1, Username: "admin", Email: "a@t.com"}).Error)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "target", Email: "t@t.com"}).Error)
	require.NoError(t, db.Create(&models.Session{ID: 10, UserID: 2, SessionToken: "t-a", CreatedAt: time.Now()}).Error)

	// Two grants with different purposes, both open for another 10 minutes.
	exp := time.Now().Add(10 * time.Minute)
	purposes := []models.MFAStepUpPurpose{models.MFAStepUpPurposeRestrictedSecretRead, models.MFAStepUpPurposeReauth}
	for _, p := range purposes {
		require.NoError(t, c.storage.CreateMFAStepUpGrant(ctx, &models.MFAStepUpGrant{UserID: 2, Purpose: p, ExpiresAt: exp}))
	}

	n, err := c.RevokeUserSessions(ctx, 1, 2)
	require.NoError(t, err)
	require.Equal(t, 1, n, "premise: the admin revoke ended the target's session")
	left, err := c.storage.ListSessionsByUser(ctx, 2)
	require.NoError(t, err)
	require.Empty(t, left, "premise: no session left")

	// TODAY'S BEHAVIOUR (ADR-135, undecided): the grants outlive the force-logout.
	for _, p := range purposes {
		g, err := c.storage.GetActiveMFAStepUpGrant(ctx, 2, p, time.Now())
		require.NoError(t, err)
		assert.NotNil(t, g, "ADR-135 is undecided: an admin RevokeUserSessions currently leaves the %q step-up grant active; "+
			"if the decision changed, flip this assertion and rename the test", p)
	}
}
