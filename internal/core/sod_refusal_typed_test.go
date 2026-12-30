// sod_refusal_typed_test.go — CORE-REFUSAL-TAILS-1 item 1: a grant or assignment
// refused by a separation-of-duties policy is an authorization refusal, so it
// matches ErrSoDPermissionDenied and ErrPermissionDenied under errors.Is at
// every preventive SoD gate, and its text is unchanged (handlers and older tests
// still read it).
package core_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testhelper"
)

func requireSoDRefusalTyped(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, core.ErrSoDPermissionDenied, "an SoD refusal must match its own sentinel: %v", err)
	require.ErrorIs(t, err, core.ErrPermissionDenied, "an SoD refusal must match ErrPermissionDenied: %v", err)
	require.NotErrorIs(t, err, core.ErrSoDValidation, "an SoD refusal is not a validation error: %v", err)
	require.Contains(t, err.Error(), "separation-of-duties", "the refusal text is unchanged")
}

// Fixture (newOverlapSoDFixture): policy roles.assign (role 21) + secrets.delete
// (role 22); target user 1, admin actor 99, group 30 holding role 21 at project
// 3, machine 5 in project 3.
func TestSoDRefusalIsTyped_AssignUserRole(t *testing.T) {
	t.Parallel()
	db := newOverlapSoDFixture(t)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	ctx := context.Background()
	require.NoError(t, c.AssignUserRole(ctx, 99, 1, 21, core.Scope{ProjectID: 3}, false))
	requireSoDRefusalTyped(t, c.AssignUserRole(ctx, 99, 1, 22, core.Scope{ProjectID: 3}, false))
}

func TestSoDRefusalIsTyped_MachineRole(t *testing.T) {
	t.Parallel()
	db := newOverlapSoDFixture(t)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	ctx := context.Background()
	require.NoError(t, c.AssignMachineRole(ctx, 5, 21, core.Scope{ProjectID: 3}, 99, false))
	requireSoDRefusalTyped(t, c.AssignMachineRole(ctx, 5, 22, core.Scope{ProjectID: 3}, 99, false))
}

func TestSoDRefusalIsTyped_GroupJoin(t *testing.T) {
	t.Parallel()
	db := newOverlapSoDFixture(t)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	ctx := context.Background()
	// User 1 already holds secrets.delete; group 30 carries roles.assign.
	require.NoError(t, c.AssignUserRole(ctx, 99, 1, 22, core.Scope{ProjectID: 3}, false))
	requireSoDRefusalTyped(t, c.AddUserToGroup(ctx, 99, false, 1, 30, 0))
}

func TestSoDRefusalIsTyped_GroupRoleGrant(t *testing.T) {
	t.Parallel()
	db := newOverlapSoDFixture(t)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	ctx := context.Background()
	// Group 31's only member (user 1) holds roles.assign; granting the group
	// secrets.delete would complete the policy for that member.
	require.NoError(t, db.Create(&models.Group{ID: 31, Name: "members"}).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: 1, GroupID: 31}).Error)
	require.NoError(t, c.AssignUserRole(ctx, 99, 1, 21, core.Scope{ProjectID: 3}, false))
	requireSoDRefusalTyped(t, c.AssignRoleToGroup(ctx, 99, 31, 22, core.Scope{ProjectID: 3}, false))
}

func TestSoDRefusalIsTyped_CreateUserGrantSet(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()
	h.AssignUserRole(t, 1, 1, nil)
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)
	_, err = h.CoreService.CreateUserWithAssignments(ctx, &core.CreateUserRequest{
		Username: "heidi", Email: "heidi@test.com", DisplayName: "Heidi", Password: "Sup3rS3cret!Pass",
	}, "viewer", []core.ProjectAssignment{{ProjectID: 1, Role: "project_developer"}}, 0, false)
	requireSoDRefusalTyped(t, err)
}
