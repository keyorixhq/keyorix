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

// TestAdminRevokeUserSessions_EndsStepUpGrants: an admin force-logout ends every MFA
// step-up grant of the target, both purposes, with the sessions (ADR-135 D3 carried to
// RevokeUserSessions, FABLE-INFOSEC-RACE-1 D-4 (a), gap G-4). Grants are keyed on the
// user, not a session, so a grant left behind kept satisfying GetActiveMFAStepUpGrant
// for a PAT of the user, or a fresh login, until its own expiry. Until D-4 this test
// pinned the opposite as undecided (TestAdminRevokeUserSessions_DoesNotEndStepUpGrants_UndecidedADR135).
func TestAdminRevokeUserSessions_EndsStepUpGrants(t *testing.T) {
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

	for _, p := range purposes {
		g, err := c.storage.GetActiveMFAStepUpGrant(ctx, 2, p, time.Now())
		require.NoError(t, err)
		assert.Nil(t, g, "an admin RevokeUserSessions must end the %q step-up grant with the sessions", p)
	}
	var ev models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", EventUserSessionsRevoked).First(&ev).Error)
	assert.Contains(t, ev.Description, "step-up grants were ended", "the account.sessions_revoked row records that the grants ended")
}
