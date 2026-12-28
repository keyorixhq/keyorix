package coretests

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func auditCountOf(t *testing.T, db *gorm.DB, eventType string, userID uint) int64 {
	t.Helper()
	var n int64
	q := db.Model(&models.AuditEvent{}).Where("event_type = ?", eventType)
	if userID != 0 {
		q = q.Where("user_id = ?", userID)
	}
	require.NoError(t, q.Count(&n).Error)
	return n
}

// P5 (ADR-140 / P-022:61): every membership transition writes its own audit
// event, attributed to the actor, one event per step of the state machine.
func TestP5_MembershipTransitionsAreAudited(t *testing.T) {
	c, db, adminID := newRevertTSCore(t)
	ctx := context.Background()

	proj, err := c.CreateProject(ctx, "p5-project", "")
	require.NoError(t, err)
	member, err := c.CreateUser(ctx, &core.CreateUserRequest{
		Username: "p5-member", Email: "p5-member@example.com", Password: "MemberPass123!xyz-long-enough",
	})
	require.NoError(t, err)

	m, err := c.InviteMember(ctx, proj.ID, member.ID, "project_developer", adminID, 0, false)
	require.NoError(t, err)
	assert.Equal(t, int64(1), auditCountOf(t, db, "membership.invited", adminID), "invite is audited with the actor")

	for _, step := range []struct{ to, event string }{
		{core.MembershipIdentityVerified, "membership.identity_verified"},
		{core.MembershipProvisioned, "membership.provisioned"},
		{core.MembershipActive, "membership.activated"},
		{core.MembershipRevoked, "membership.revoked"},
	} {
		assert.Zerof(t, auditCountOf(t, db, step.event, 0), "%s must not exist before the transition", step.event)
		_, err := c.TransitionMembership(ctx, proj.ID, m.ID, step.to, adminID, false)
		require.NoErrorf(t, err, "transition to %s", step.to)
		assert.Equalf(t, int64(1), auditCountOf(t, db, step.event, adminID), "%s audited once with the actor", step.event)
	}
}

// P18 (P-025:141-149): each account-state transition is audited under its own
// event name, attributed to the acting admin.
func TestP18_AccountTransitionsAreAudited(t *testing.T) {
	c, db, adminID := newRevertTSCore(t)
	ctx := context.Background()

	target, err := c.CreateUser(ctx, &core.CreateUserRequest{
		Username: "p18-target", Email: "p18-target@example.com", Password: "TargetPass123!xyz-long-enough",
	})
	require.NoError(t, err)

	steps := []struct {
		event string
		do    func() error
	}{
		{"account.suspended", func() error { return c.SuspendUser(ctx, adminID, target.ID) }},
		{"account.reactivated", func() error { return c.ReactivateUser(ctx, adminID, target.ID) }},
		{"account.password_reset_required", func() error { return c.RequirePasswordReset(ctx, adminID, target.ID) }},
	}
	for _, s := range steps {
		assert.Zerof(t, auditCountOf(t, db, s.event, 0), "%s must not exist before the transition", s.event)
		require.NoError(t, s.do(), s.event)
		assert.Equalf(t, int64(1), auditCountOf(t, db, s.event, adminID), "%s audited once with the actor", s.event)
	}
}
