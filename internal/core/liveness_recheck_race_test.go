package core

// INFOSEC-LIVENESS-RECHECK-1 (FABLE-INFOSEC-RACE-1 C13, C11, decision D-3 (a)): a
// permitting write that races a restricting decision re-checks inside its own
// transaction. C13: the role grant of an access-request approval re-checks the
// project in the store (assignUserRole -> lockLiveParent). C11: the break-glass
// grant re-checks project membership in grantBreakGlassTx. Each race is driven
// the way the audit proved it: replica B's restricting call commits between
// replica A's pre-check and A's write.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestLivenessRecheck_C13_ApproveAccessRequest_vs_DeleteProject(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()

	proj, err := st.CreateProject(ctx, &models.Project{Name: "race1-c13", Description: "d"})
	require.NoError(t, err)
	requester, err := st.CreateUser(ctx, foldedTestUser(t, "requester", "requester@example.com"))
	require.NoError(t, err)
	req, err := st.CreateAccessRequest(ctx, &models.AccessRequest{
		ProjectID: proj.ID, UserID: requester.ID, SuggestedRole: "project_viewer", State: AccessRequestPending,
	})
	require.NoError(t, err)

	cB := NewKeyorixCore(st)
	var (
		armed  bool
		once   sync.Once
		delErr error
	)
	// GetRoleByName is the first storage call after the approval's project
	// liveness read: replica B's DeleteProject commits there, before A's grant
	// transaction.
	c.storage = hooked(st, &storeHooks{
		GetRoleByName: func(next storage.Storage, ctx context.Context, name string) (*models.Role, error) {
			if armed {
				once.Do(func() { delErr = cB.DeleteProject(context.Background(), 1, proj.ID, false) })
			}
			return next.GetRoleByName(ctx, name)
		},
	})
	armed = true
	_, approveErr := c.ApproveAccessRequestWithExpiry(ctx, proj.ID, req.ID, 1, 0, "project_viewer", time.Hour*24*365)
	armed = false
	c.storage = st
	require.NoError(t, delErr, "the interleaved DeleteProject must have committed")

	require.Error(t, approveErr, "the approval must fail: the project was deleted before its grant")
	require.ErrorIs(t, approveErr, storage.ErrParentDeleted)
	reloaded, err := st.GetAccessRequest(ctx, req.ID)
	require.NoError(t, err)
	require.Equal(t, AccessRequestPending, reloaded.State, "the refused grant rolls the approval back with it")

	// The restore brings back nothing nobody granted after it.
	require.NoError(t, cB.RestoreProject(ctx, 1, proj.ID))
	roles, err := st.GetUserRoleIDsExact(ctx, requester.ID, storage.Scope{ProjectID: proj.ID})
	require.NoError(t, err)
	require.Empty(t, roles, "no role grant may survive under the deleted project into the restore")
	allowed, err := cB.Authorize(ctx, requester.ID, "secrets.read", Scope{ProjectID: proj.ID})
	require.NoError(t, err)
	require.False(t, allowed)
}

// Negative: with no delete in between the approval grants the role as before.
func TestLivenessRecheck_C13_ApproveAccessRequest_LiveProjectStillGrants(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()

	proj, err := st.CreateProject(ctx, &models.Project{Name: "race1-c13-live", Description: "d"})
	require.NoError(t, err)
	requester, err := st.CreateUser(ctx, foldedTestUser(t, "requester", "requester@example.com"))
	require.NoError(t, err)
	req, err := st.CreateAccessRequest(ctx, &models.AccessRequest{
		ProjectID: proj.ID, UserID: requester.ID, SuggestedRole: "project_viewer", State: AccessRequestPending,
	})
	require.NoError(t, err)

	_, err = c.ApproveAccessRequestWithExpiry(ctx, proj.ID, req.ID, 1, 0, "project_viewer", time.Hour*24*365)
	require.NoError(t, err)
	roles, err := st.GetUserRoleIDsExact(ctx, requester.ID, storage.Scope{ProjectID: proj.ID})
	require.NoError(t, err)
	require.Len(t, roles, 1)
}

func TestLivenessRecheck_C11_BreakGlass_vs_RemoveProjectMember(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()

	proj, err := st.CreateProject(ctx, &models.Project{Name: "bg-proj", Description: "d"})
	require.NoError(t, err)
	u, err := st.CreateUser(ctx, foldedTestUser(t, "responder", "responder@example.com"))
	require.NoError(t, err)
	require.NoError(t, c.AddProjectMember(ctx, 1, proj.ID, u.ID, "project_viewer", false))
	c.SetBreakGlassPolicy(BreakGlassPolicy{Enabled: true, EmergencyRole: "project_developer", DefaultTTL: time.Hour, MaxTTL: 4 * time.Hour})

	// Replica B's removal commits right before A takes the project-admin-guard
	// lock: after A's membership check, before A's grant transaction.
	var (
		armed  bool
		once   sync.Once
		remErr error
	)
	c.storage = hooked(st, &storeHooks{
		WithNamedLock: func(next storage.Storage, ctx context.Context, key string, fn func(ctx context.Context) error) error {
			if armed && key == projectAdminGuardLockKey(proj.ID) {
				once.Do(func() { remErr = NewKeyorixCore(st).RemoveProjectMember(ctx, 1, proj.ID, u.ID) })
			}
			return next.WithNamedLock(ctx, key, fn)
		},
	})
	armed = true
	act, actErr := c.ActivateBreakGlass(ctx, proj.ID, u.ID, "prod incident, needs immediate access", "")
	armed = false
	c.storage = st
	require.NoError(t, remErr, "the interleaved removal must have committed")

	require.Error(t, actErr, "a member removed before the grant transaction must not activate break-glass")
	require.Nil(t, act)
	require.True(t, errors.Is(actErr, ErrBreakGlassNotProjectMember), "got %v", actErr)
	roleIDs, err := st.GetUserRoleIDsExact(ctx, u.ID, storage.Scope{ProjectID: proj.ID})
	require.NoError(t, err)
	require.Empty(t, roleIDs, "the removed member must not hold the emergency role")
	member, err := st.IsProjectMember(ctx, u.ID, proj.ID)
	require.NoError(t, err)
	require.False(t, member)
	acts, err := st.ListBreakGlassActivations(ctx, proj.ID)
	require.NoError(t, err)
	require.Empty(t, acts, "the refused activation leaves no activation row")
}

// Negative: a member who stays a member still activates.
func TestLivenessRecheck_C11_BreakGlass_MemberStillActivates(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()

	proj, err := st.CreateProject(ctx, &models.Project{Name: "bg-proj-live", Description: "d"})
	require.NoError(t, err)
	u, err := st.CreateUser(ctx, foldedTestUser(t, "responder", "responder@example.com"))
	require.NoError(t, err)
	require.NoError(t, c.AddProjectMember(ctx, 1, proj.ID, u.ID, "project_viewer", false))
	c.SetBreakGlassPolicy(BreakGlassPolicy{Enabled: true, EmergencyRole: "project_developer", DefaultTTL: time.Hour, MaxTTL: 4 * time.Hour})

	act, err := c.ActivateBreakGlass(ctx, proj.ID, u.ID, "prod incident, needs immediate access", "")
	require.NoError(t, err)
	require.NotNil(t, act)
	roleIDs, err := st.GetUserRoleIDsExact(ctx, u.ID, storage.Scope{ProjectID: proj.ID})
	require.NoError(t, err)
	require.Len(t, roleIDs, 2, "the viewer membership plus the emergency role")
}

// Behaviour change: a project-scoped grant at a project that does not exist is
// refused (before, the grant row was written and authorized nothing). The
// refusal is storage.ErrParentDeleted, REST 409 / gRPC FailedPrecondition.
func TestLivenessRecheck_AddProjectMember_MissingProjectRefused(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, foldedTestUser(t, "member", "member@example.com"))
	require.NoError(t, err)
	err = c.AddProjectMember(ctx, 1, 4242, u.ID, "project_viewer", false)
	require.Error(t, err)
	require.ErrorIs(t, err, storage.ErrParentDeleted)
	roles, err := st.GetUserRoleIDsExact(ctx, u.ID, storage.Scope{ProjectID: 4242})
	require.NoError(t, err)
	require.Empty(t, roles)
}
