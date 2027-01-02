package core

// ACCOUNT-STATE-TAILS-2 item 3 (ACCOUNT-STATE-TAILS-1 LEFTOVERS, first bullet):
// creating a pending membership or an invitation writes a deferred grant, and
// that creation is not fenced. What makes this safe is that the grant itself is
// written later, at invitation accept or membership activation, through
// assignUserRole, whose last fence re-checks the granting actor on its locked
// row (actorActiveFence; ADR-139, row "AssignUserRole / assignUserRole (also
// AddProjectMember, membership activation, invitation accept)"). These tests
// pin that for the deferred paths under the race ADR-139 is about: replica A's
// request passes every pre-transaction read of the actor, replica B's
// SuspendUser(actor) commits, then A's grant transaction runs. The grant must
// not land, and the refusal must come from inside the grant's transaction (the
// actor's row lock there is observed), not from an earlier check.
//
// The invitee's own account state is not a grant gate: ADR-139 row
// "Role grant, target liveness" allows a grant to a suspended target by design
// (it takes effect on reactivation). TestDeferredGrant_SuspendedInvitee pins
// that activation of a suspended invitee's pending membership grants the role
// and leaves the account suspended.
//
// Two independent connection pools into one database (SQLite shared file, and
// PostgreSQL when KEYORIX_TEST_PG_DSN is set).

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// actorRefusalText is the ADR-139 actor refusal (errActingAccountInactive). The
// tests match its text rather than the sentinel so they build, and fail, at a base
// that predates the in-transaction grant fence, where the same text was returned.
const actorRefusalText = "the acting account is not active"

// deferredGrantCoreA is a core over replica A. The first time the actor's
// account is read outside a transaction while ready() holds, concurrent
// (replica B's operation) runs to completion right after that read returns.
// fenced reports whether a transaction on A row-locked the actor afterwards:
// the in-transaction re-check (actorActiveFence) ran.
func deferredGrantCoreA(t *testing.T, f *ctaReview, actorID uint, ready func() bool, concurrent func() error) (c *KeyorixCore, result func() (fired bool, err error, fenced bool)) {
	t.Helper()
	var (
		mu     sync.Mutex
		fired  bool
		bErr   error
		fenced bool
	)
	// Inner layer: sees calls made through a transaction's handle.
	inner := hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
		WrapTx: true,
		LockUserForUpdate: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
			mu.Lock()
			if fired && id == actorID {
				fenced = true
			}
			mu.Unlock()
			return next.LockUserForUpdate(ctx, id)
		},
	})
	// Outer layer: sees only calls made outside a transaction.
	c = NewKeyorixCore(hooked(inner, &storeHooks{
		GetUser: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
			u, err := next.GetUser(ctx, id)
			mu.Lock()
			run := !fired && err == nil && id == actorID && ready()
			if run {
				fired = true
			}
			mu.Unlock()
			if run {
				bErr = concurrent()
			}
			return u, err
		},
	}))
	c.SetAuthEncryptor(f.enc)
	return c, func() (bool, error, bool) {
		mu.Lock()
		defer mu.Unlock()
		return fired, bErr, fenced
	}
}

// deferredGrantActor is a second install administrator (so it can be
// suspended without tripping the last-admin guard), as actorGrantWorld.
func deferredGrantActor(t *testing.T, f *ctaReview, name string) *models.User {
	t.Helper()
	actor := f.user(name, "project_admin")
	f.grantAt(actor.ID, "admin", Scope{})
	return actor
}

func (f *ctaReview) accountState(id uint) string {
	f.t.Helper()
	var state string
	require.NoError(f.t, f.setupDB.Model(&models.User{}).Where("id = ?", id).Pluck("account_state", &state).Error)
	return state
}

// projectRoleRows counts userID's role rows at the fixture project, on any
// environment, soft-deleted users included.
func (f *ctaReview) projectRoleRows(userID uint) int64 {
	f.t.Helper()
	var n int64
	require.NoError(f.t, f.setupDB.Model(&models.UserRole{}).
		Where("user_id = ? AND project_id = ?", userID, f.projectID).Count(&n).Error)
	return n
}

// seedProjectInvite writes a pending project invitation by inviterID for email
// (role project_developer, open validation mode, so accept grants at once) and
// its invitation-accept link, and returns the raw link token.
func seedProjectInvite(t *testing.T, f *ctaReview, inviterID uint, email, raw string) *models.ProjectInvitation {
	t.Helper()
	st := f.setup.Storage()
	now := time.Now().UTC()
	future := now.Add(24 * time.Hour)
	inv, err := st.CreateProjectInvitation(f.ctx, &models.ProjectInvitation{
		ProjectID: f.projectID, Email: email, Role: "project_developer", State: InvitationPending,
		InvitedBy: inviterID, ValidationModeAtInvite: ValidationModeOpen, ExpiresAt: &future, CreatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.CreateSetupToken(f.ctx, &models.SetupToken{
		TokenHash: sha256Hex(raw), Purpose: SetupPurposeInvitationAccept, SubjectEmail: email,
		InvitationID: &inv.ID, State: SetupTokenActive, ExpiresAt: future, CreatedBy: inviterID,
	})
	require.NoError(t, err)
	return inv
}

// inviteeIDs lists every account row for email, soft-deleted ones included (a
// refused accept abandons the account it created).
func (f *ctaReview) inviteeIDs(email string) []uint {
	f.t.Helper()
	var ids []uint
	require.NoError(f.t, f.setupDB.Unscoped().Model(&models.User{}).Where("email = ?", email).Pluck("id", &ids).Error)
	return ids
}

// TestDeferredGrantRace_InvitationAccept_vs_SuspendInviter: the invitation's
// grants are made from the inviter's authority. The inviter is suspended after
// the accept's last pre-transaction read of it (requireInviterActive in
// applyInvitationGrants); the grant transaction refuses, nothing is granted,
// and the invitation stays pending.
func TestDeferredGrantRace_InvitationAccept_vs_SuspendInviter(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			inviter := deferredGrantActor(t, f, "dg-inviter")
			email := "dg-invitee-" + be.name + "@example.test"
			raw := setupPrefix + "dg-accept-race-" + be.name
			inv := seedProjectInvite(t, f, inviter.ID, email, raw)
			// Armed once the invitee's account exists: the next read of the inviter
			// is applyInvitationGrants' re-check, the last before the grant.
			ready := func() bool { return len(f.inviteeIDs(email)) > 0 }
			c, result := deferredGrantCoreA(t, f, inviter.ID, ready, func() error {
				return f.coreB.SuspendUser(f.ctx, f.adminID, inviter.ID)
			})

			_, err := c.CompleteSetup(f.ctx, raw, strongPw, "ua", "198.51.100.7")
			fired, bErr, fenced := result()
			require.True(t, fired, "the inviter was never read after the account was created: the interleaving under test never happened")
			require.NoError(t, bErr, "the suspension must commit")
			require.Error(t, err, "an accept whose inviter was suspended before the grant transaction must be refused")
			// The account exists by then, so the accept is abandoned
			// (abandonInvitationAccept): the account is removed, and the returned
			// error names the grant's refusal as text, not as a wrapped error.
			require.True(t, errors.Is(err, ErrInvitationAcceptAbandoned), "got %v", err)
			require.ErrorContains(t, err, actorRefusalText, "the cause must be the ADR-139 actor refusal")
			require.True(t, fenced, "the refusal must come from the grant transaction's re-check of the inviter, not an earlier read")
			require.Equal(t, AccountSuspended, f.accountState(inviter.ID))
			for _, id := range f.inviteeIDs(email) {
				require.Zero(t, f.projectRoleRows(id), "no role may come from a suspended inviter's authority")
				var members int64
				require.NoError(t, f.setupDB.Model(&models.ProjectMembership{}).
					Where("user_id = ? AND state = ?", id, MembershipActive).Count(&members).Error)
				require.Zero(t, members, "no active membership for the invitee")
			}
			var state string
			require.NoError(t, f.setupDB.Model(&models.ProjectInvitation{}).Where("id = ?", inv.ID).Pluck("state", &state).Error)
			require.Equal(t, InvitationPending, state, "the refused accept leaves the invitation pending")
		})
	}
}

// TestDeferredGrantRace_MembershipActivation_vs_SuspendActor: a provisioned
// (pending) membership is activated; the activating actor is suspended after
// TransitionMembership's pre-transaction read of it. The grant transaction
// refuses, nothing is granted, and the membership goes back to provisioned.
func TestDeferredGrantRace_MembershipActivation_vs_SuspendActor(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			actor := deferredGrantActor(t, f, "dg-activator")
			member := f.user("dg-member", "")
			m := seedProvisionedMembership(t, f, member.ID)
			c, result := deferredGrantCoreA(t, f, actor.ID, func() bool { return true }, func() error {
				return f.coreB.SuspendUser(f.ctx, f.adminID, actor.ID)
			})

			_, err := c.TransitionMembership(f.ctx, f.projectID, m.ID, MembershipActive, actor.ID, false)
			fired, bErr, fenced := result()
			require.True(t, fired, "the actor was never read: the interleaving under test never happened")
			require.NoError(t, bErr, "the suspension must commit")
			require.Error(t, err, "an activation by an actor suspended before the grant transaction must be refused")
			require.ErrorContains(t, err, actorRefusalText, "the refusal must be the ADR-139 actor refusal")
			require.True(t, fenced, "the refusal must come from the grant transaction's re-check of the actor, not an earlier read")
			require.Zero(t, f.projectRoleRows(member.ID), "no role may be granted by a suspended actor")
			var state string
			require.NoError(t, f.setupDB.Model(&models.ProjectMembership{}).Where("id = ?", m.ID).Pluck("state", &state).Error)
			require.Equal(t, MembershipProvisioned, state, "the refused activation is reverted, so it can be retried")
		})
	}
}

// TestDeferredGrant_ActiveActorControl: with no suspension, the same accept
// and activation both grant, so the refusals above are the actor's state.
func TestDeferredGrant_ActiveActorControl(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			actor := deferredGrantActor(t, f, "dg-control")
			email := "dg-control-" + be.name + "@example.test"
			raw := setupPrefix + "dg-control-" + be.name
			seedProjectInvite(t, f, actor.ID, email, raw)
			c, _ := deferredGrantCoreA(t, f, actor.ID, func() bool { return false }, func() error { return nil })

			_, err := c.CompleteSetup(f.ctx, raw, strongPw, "ua", "198.51.100.7")
			require.NoError(t, err)
			ids := f.inviteeIDs(email)
			require.Len(t, ids, 1)
			require.EqualValues(t, 1, f.projectRoleRows(ids[0]), "the accept grants the invitation's role")

			member := f.user("dg-control-member", "")
			m := seedProvisionedMembership(t, f, member.ID)
			_, err = c.TransitionMembership(f.ctx, f.projectID, m.ID, MembershipActive, actor.ID, false)
			require.NoError(t, err)
			require.EqualValues(t, 1, f.projectRoleRows(member.ID), "the activation grants the membership's role")
		})
	}
}

// TestDeferredGrant_SuspendedInvitee: a suspended invitee's pending membership,
// activated by an active administrator, grants the role (ADR-139: a grant to a
// suspended target is allowed and takes effect on reactivation), and the
// activation does not reinstate the account.
func TestDeferredGrant_SuspendedInvitee(t *testing.T) {
	for _, be := range c12Backends {
		t.Run(be.name, func(t *testing.T) {
			f := be.open(t)
			actor := deferredGrantActor(t, f, "dg-admin")
			member := f.user("dg-suspended-member", "")
			m := seedProvisionedMembership(t, f, member.ID)
			require.NoError(t, f.coreB.SuspendUser(f.ctx, f.adminID, member.ID))

			_, err := f.coreA.TransitionMembership(f.ctx, f.projectID, m.ID, MembershipActive, actor.ID, false)
			require.NoError(t, err, "a suspended invitee's membership may be activated")
			require.EqualValues(t, 1, f.projectRoleRows(member.ID), "the role is granted, inert while the account is suspended")
			require.Equal(t, AccountSuspended, f.accountState(member.ID), "activation must not reinstate a suspended account")
		})
	}
}

// seedProvisionedMembership writes a provisioned (pending, one step before
// active) project_developer membership for userID in the fixture project,
// invited by the fixture administrator.
func seedProvisionedMembership(t *testing.T, f *ctaReview, userID uint) *models.ProjectMembership {
	t.Helper()
	now := time.Now().UTC()
	m, err := f.setup.Storage().CreateProjectMembership(f.ctx, &models.ProjectMembership{
		ProjectID: f.projectID, UserID: userID, Role: "project_developer", State: MembershipProvisioned,
		InvitedBy: f.adminID, InvitedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	return m
}
