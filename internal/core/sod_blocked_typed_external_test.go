package core_test

// sod_blocked_typed_external_test.go — CORE-AUTHZ-LOWS-1 item 1. sodBlockedErr was a plain
// fmt.Errorf, so a grant refused by a separation-of-duties policy matched neither
// ErrSoDPermissionDenied nor ErrPermissionDenied and every transport answered it as an internal
// fault. Each preventive caller (user grant, group join; the machine-assign caller is covered in
// sod_machine_grant_violation_test.go) must now return a typed refusal with the text unchanged.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testhelper"
)

func requireTypedSoDRefusal(t *testing.T, err error, detail string) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, core.ErrSoDPermissionDenied)
	assert.ErrorIs(t, err, core.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "cannot "+detail+": it would create a separation-of-duties violation with policy")
}

func TestSoDBlockedGrant_MatchesPermissionDenied(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.CreateTestUser(t, "sodtyped-grant", 80)
	h.AssignUserRole(t, 80, 4, nil) // viewer: secrets.read
	h.AssignUserRole(t, 1, 1, nil)  // actor 1 is admin-tier to manage SoD policies
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)

	err = h.CoreService.AssignUserRole(ctx, 0, 80, 3, core.Scope{}, false) // editor adds secrets.write
	requireTypedSoDRefusal(t, err, "grant this role")
}

func TestSoDBlockedGroupJoin_MatchesPermissionDenied(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	seedIsolatedRole(t, h, "sodtyped_read_only", "secrets.read", 74)
	seedIsolatedRole(t, h, "sodtyped_write_only", "secrets.write", 75)
	h.CreateTestUser(t, "sodtyped-join", 74)
	h.AssignUserRole(t, 74, 74, nil) // secrets.read held directly
	h.CreateTestGroup(t, "sodtyped-group", "", 52)
	h.AssignGroupRole(t, 52, 75, nil) // the group grants secrets.write

	h.AssignUserRole(t, 1, 1, nil)
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)

	h.AssignUserRole(t, 75, 1, nil) // an admin actor, so only the SoD gate is exercised
	h.EnsureActiveUser(t, 75)
	err = h.CoreService.AddUserToGroup(ctx, 75, false, 74, 52, 0)
	requireTypedSoDRefusal(t, err, "join this group")
}

// The two sibling refusals of the same class (REVIEW-6303-DEEP-1 MEDIUM-1): granting a role to a
// group whose member would complete a policy, and creating a user whose combined grant set would.
// Both were plain fmt.Errorf, so REST answered 500 for a policy refusal.
func TestSoDBlockedGroupRoleGrant_MatchesPermissionDenied(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	seedIsolatedRole(t, h, "sodtyped_grp_read_only", "secrets.read", 74)
	seedIsolatedRole(t, h, "sodtyped_grp_write_only", "secrets.write", 75)
	h.CreateTestUser(t, "sodtyped-grpgrant", 74)
	h.AssignUserRole(t, 74, 74, nil) // secrets.read held directly
	h.CreateTestGroup(t, "sodtyped-grpgrant-group", "", 52)
	h.AssignUserToGroup(t, 74, 52)

	h.AssignUserRole(t, 1, 1, nil)
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)

	err = h.CoreService.AssignRoleToGroup(ctx, 0, 52, 75, core.Scope{}, false)
	require.Error(t, err)
	assert.ErrorIs(t, err, core.ErrSoDPermissionDenied)
	assert.ErrorIs(t, err, core.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "cannot assign this role to the group: it would create a separation-of-duties violation for member 74 with policy")
}

func TestSoDBlockedCreateUserWithAssignments_MatchesPermissionDenied(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.AssignUserRole(t, 1, 1, nil)
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)

	_, err = h.CoreService.CreateUserWithAssignments(ctx, &core.CreateUserRequest{
		Username: "sodtyped-create", Email: "sodtyped-create@test.com", DisplayName: "SoD Typed", Password: "Sup3rS3cret!Pass",
	}, "viewer", []core.ProjectAssignment{{ProjectID: 1, Role: "project_developer"}}, 0, false)
	require.Error(t, err)
	assert.ErrorIs(t, err, core.ErrSoDPermissionDenied)
	assert.ErrorIs(t, err, core.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "cannot create user: the combined role assignments would create a separation-of-duties violation with policy")
}
