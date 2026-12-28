package core_test

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testhelper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DetectSoDViolations flags a user whose effective permissions include both sides
// of a policy, and leaves a user holding only one side alone.
func TestDetectSoDViolations(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))

	ctx := context.Background()
	// editor (role 3) grants secrets.write + users.read; viewer (role 4) grants
	// secrets.read + users.read (no secrets.write).
	h.CreateTestUser(t, "alice", 10)
	h.AssignUserRole(t, 10, 3, nil) // editor (global) → holds both
	h.CreateTestUser(t, "bob", 11)
	h.AssignUserRole(t, 11, 4, nil) // viewer → only users.read

	h.AssignUserRole(t, 1, 1, nil) // #1529: actor 1 must now be admin-tier to manage SoD policies
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "write-vs-useradmin", "", "secrets.write", "users.read")
	require.NoError(t, err)

	violations, err := h.CoreService.DetectSoDViolations(ctx)
	require.NoError(t, err)

	var users []string
	require.False(t, violations.Degraded)
	for _, v := range violations.Violations {
		users = append(users, v.Username)
		assert.Equal(t, "write-vs-useradmin", v.PolicyName)
	}
	assert.Contains(t, users, "alice", "alice (editor) holds both secrets.write and users.read")
	assert.NotContains(t, users, "bob", "bob (viewer) lacks secrets.write")
}

// A toxic combination assembled across a DIRECT role and a GROUP-inherited role is
// still a violation — the detector must union both, exactly as Authorize does. Before
// the fix it consulted only direct user_roles, so a conflict satisfied via a group
// grant went silently undetected.
func TestDetectSoDViolations_GroupInheritedPermission(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	// carol holds secrets.read DIRECTLY (viewer, role 4) and secrets.write only via a
	// group carrying editor (role 3). Neither alone violates; together they do.
	h.CreateTestUser(t, "carol", 12)
	h.AssignUserRole(t, 12, 4, nil) // viewer (direct) → secrets.read
	h.CreateTestGroup(t, "writers", "secrets writers", 30)
	h.AssignGroupRole(t, 30, 3, nil) // group carries editor → secrets.write
	h.AssignUserToGroup(t, 12, 30)

	// dave holds only the direct viewer role — the negative control.
	h.CreateTestUser(t, "dave", 13)
	h.AssignUserRole(t, 13, 4, nil)

	h.AssignUserRole(t, 1, 1, nil) // #1529: actor 1 must now be admin-tier to manage SoD policies
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)

	violations, err := h.CoreService.DetectSoDViolations(ctx)
	require.NoError(t, err)

	var users []string
	require.False(t, violations.Degraded)
	for _, v := range violations.Violations {
		users = append(users, v.Username)
	}
	assert.Contains(t, users, "carol", "carol holds secrets.write via her group and secrets.read directly")
	assert.NotContains(t, users, "dave", "dave holds only secrets.read")
}

// A user holding an admin permission-bypass role effectively holds BOTH sides of
// every policy — Authorize short-circuits on the admin role before consulting
// role_permissions, so the SoD scan must flag the admin even when their explicit
// role_permissions name only one side (or neither). Before the fix this most-
// privileged principal was invisible to the control.
func TestDetectSoDViolations_AdminBypass(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	// erin holds the admin role (role 2) — a permission-bypass role.
	h.CreateTestUser(t, "erin", 14)
	h.AssignUserRole(t, 14, 2, nil)
	// frank is a plain viewer (role 4) — holds neither side, the negative control.
	h.CreateTestUser(t, "frank", 15)
	h.AssignUserRole(t, 15, 4, nil)

	// A policy over two permissions the admin role does NOT explicitly enumerate.
	h.AssignUserRole(t, 1, 1, nil) // #1529: actor 1 must now be admin-tier to manage SoD policies
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "approve-vs-admin", "", "access_requests.approve", "system.write")
	require.NoError(t, err)

	violations, err := h.CoreService.DetectSoDViolations(ctx)
	require.NoError(t, err)

	var erinV *struct {
		detail   string
		username string
	}
	require.False(t, violations.Degraded)
	for _, v := range violations.Violations {
		if v.Username == "erin" {
			erinV = &struct {
				detail   string
				username string
			}{v.Detail, v.Username}
			assert.Equal(t, "user", v.PrincipalType)
		}
		assert.NotEqual(t, "frank", v.Username, "a plain viewer must not be flagged")
	}
	require.NotNil(t, erinV, "the admin must be flagged for the policy via bypass")
	assert.Contains(t, erinV.detail, "admin role")
}

// Machine identities hold roles and are authorized too, so a machine that holds both
// sides of a policy via its roles is a real violation. Before the fix the scan only
// iterated human users and never examined automation principals.
func TestDetectSoDViolations_MachinePrincipal(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{},
		&models.MachineIdentity{}, &models.MachineIdentityRole{}))
	ctx := context.Background()

	// A CI machine that holds editor (role 3 → secrets.write) AND auditor (role 5 →
	// audit.read), a toxic write+audit combination.
	require.NoError(t, h.DB.Create(&models.MachineIdentity{ID: 70, Name: "ci-bot", State: "active", ProjectID: 1}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{MachineIdentityID: 70, RoleID: 3}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{MachineIdentityID: 70, RoleID: 5}).Error)
	// A suspended machine with the same grants must be ignored.
	require.NoError(t, h.DB.Create(&models.MachineIdentity{ID: 71, Name: "old-bot", State: "suspended", ProjectID: 1}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{MachineIdentityID: 71, RoleID: 3}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{MachineIdentityID: 71, RoleID: 5}).Error)

	h.AssignUserRole(t, 1, 1, nil) // #1529: actor 1 must now be admin-tier to manage SoD policies
	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "write-vs-audit", "", "secrets.write", "audit.read")
	require.NoError(t, err)

	violations, err := h.CoreService.DetectSoDViolations(ctx)
	require.NoError(t, err)

	var found bool
	require.False(t, violations.Degraded)
	for _, v := range violations.Violations {
		if v.PrincipalType == "machine" && v.Username == "ci-bot" {
			found = true
			assert.Equal(t, uint(70), v.UserID)
		}
		assert.NotEqual(t, "old-bot", v.Username, "a suspended machine must not be flagged")
	}
	assert.True(t, found, "the active CI machine holding both sides must be flagged")
}

// With no policies, there are no violations.
func TestDetectSoDViolations_NoPolicies(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}))
	h.CreateTestUser(t, "alice", 10)
	h.AssignUserRole(t, 10, 3, nil)

	v, err := h.CoreService.DetectSoDViolations(context.Background())
	require.NoError(t, err)
	assert.False(t, v.Degraded)
	assert.Empty(t, v.Violations)
}

// CreateSoDPolicy validates its inputs.
func TestCreateSoDPolicy_Validation(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	// #1529: actor 1 must be admin-tier to manage SoD policies now -- granted
	// once, covers every call below (validation failures never reach the
	// authority check at all, since it runs after field validation; the check
	// only matters for the valid-policy calls further down).
	h.AssignUserRole(t, 1, 1, nil)

	_, err := h.CoreService.CreateSoDPolicy(ctx, 1, "", "", "a", "b")
	require.Error(t, err, "name required")
	_, err = h.CoreService.CreateSoDPolicy(ctx, 1, "n", "", "secrets.read", "secrets.read")
	require.Error(t, err, "the two permissions must differ")
	_, err = h.CoreService.CreateSoDPolicy(ctx, 1, "n", "", "secrets.read", "")
	require.Error(t, err, "both permissions required")

	// A valid policy is listed and deletable.
	p, err := h.CoreService.CreateSoDPolicy(ctx, 1, "ok", "d", "roles.assign", "secrets.delete")
	require.NoError(t, err)
	list, err := h.CoreService.ListSoDPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NoError(t, h.CoreService.DeleteSoDPolicy(ctx, 1, p.ID))
	require.Error(t, h.CoreService.DeleteSoDPolicy(ctx, 1, p.ID), "already deleted")
}

// #1529: a non-admin-tier actor cannot define a SoD policy at all -- proves
// CreateSoDPolicy's authority gate actually rejects the negative case, not
// just the validation errors TestCreateSoDPolicy_Validation exercises above.
func TestCreateSoDPolicy_DeniesNonAdmin(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.CreateTestUser(t, "eve", 20)
	h.AssignUserRole(t, 20, 3, nil) // editor -- not admin-tier

	_, err := h.CoreService.CreateSoDPolicy(ctx, 20, "no-approve-and-admin", "", "access_requests.approve", "secrets.admin")
	require.Error(t, err, "a non-admin-tier actor must not be able to define a SoD policy")

	list, err := h.CoreService.ListSoDPolicies(ctx)
	require.NoError(t, err)
	assert.Empty(t, list, "the denied create must not have persisted a policy")
}

// #1529: an actor who neither created the policy nor holds an admin-tier
// role must be denied a delete -- the negative case for DeleteSoDPolicy's
// creator-or-admin gate.
func TestDeleteSoDPolicy_DeniesNonCreatorNonAdmin(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.AssignUserRole(t, 1, 1, nil) // actor 1: admin-tier, creates the policy
	p, err := h.CoreService.CreateSoDPolicy(ctx, 1, "no-write-and-audit", "", "secrets.write", "audit.read")
	require.NoError(t, err)

	h.CreateTestUser(t, "frank", 21)
	h.AssignUserRole(t, 21, 4, nil) // viewer -- neither the creator nor admin-tier

	err = h.CoreService.DeleteSoDPolicy(ctx, 21, p.ID)
	require.Error(t, err, "a non-creator, non-admin actor must not be able to delete the policy")

	list, err := h.CoreService.ListSoDPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "the denied delete must not have removed the policy")
}

// REVIEW-6206-DEEP-1 F1: the user purge clears a purged creator's
// sod_policies.created_by to 0, and every machine-identity request reaches core
// with actorID 0. The creator branch must not match 0, or any machine caller
// holding system.write could delete the policy (a preventive control).
func TestDeleteSoDPolicy_ZeroCreatorNotMatchedByMachineActor(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.AssignUserRole(t, 1, 1, nil) // actor 1: admin-tier, creates the policy
	p, err := h.CoreService.CreateSoDPolicy(ctx, 1, "no-write-and-audit", "", "secrets.write", "audit.read")
	require.NoError(t, err)

	// What UserPurgeNullifies leaves after the creator is purged.
	h.ExecuteRawSQL(t, "UPDATE sod_policies SET created_by = 0 WHERE id = ?", p.ID)

	err = h.CoreService.DeleteSoDPolicy(ctx, 0, p.ID)
	require.Error(t, err, "a machine actor (id 0) must not match a cleared creator")
	assert.True(t, errors.Is(err, core.ErrSoDPermissionDenied), "want the permission denial, got %v", err)

	list, err := h.CoreService.ListSoDPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "the denied delete must not have removed the policy")

	require.NoError(t, h.CoreService.DeleteSoDPolicy(ctx, 1, p.ID), "an admin-tier principal may still delete it")
}

// #1529: the creator of a policy can still delete it even after losing
// admin-tier status -- proves the creator branch of the creator-OR-admin
// gate is sufficient on its own, not merely redundant with the admin check.
func TestDeleteSoDPolicy_CreatorSucceedsEvenIfNoLongerAdmin(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.AssignUserRole(t, 1, 1, nil) // actor 1: admin-tier, creates the policy
	p, err := h.CoreService.CreateSoDPolicy(ctx, 1, "no-create-and-delete-users", "", "users.create", "users.delete")
	require.NoError(t, err)

	// Simulate the creator being demoted after creation: revoke the admin-tier
	// role grant directly (no helper for role removal, so raw SQL).
	h.ExecuteRawSQL(t, "DELETE FROM user_roles WHERE user_id = ? AND role_id = ?", 1, 1)

	require.NoError(t, h.CoreService.DeleteSoDPolicy(ctx, 1, p.ID), "the creator must still be able to delete their own policy without admin-tier status")
}

// FIX-6 (adversarial review run 2): a non-admin, non-creator caller must get
// the IDENTICAL denial (same error classification, same message) whether the
// target policy id doesn't exist at all, or exists but belongs to someone
// else -- otherwise a caller holding this route's own gate (system.write) but
// no creator/admin standing can enumerate valid SoD policy IDs by watching
// which response they get. Before this fix, a nonexistent id surfaced
// GetSoDPolicy's raw "not found" error (404) while an existing-but-foreign id
// surfaced a distinct "permission denied" error (403) -- a reliable oracle.
func TestDeleteSoDPolicy_NonAdmin_NonExistentAndNonOwned_IdenticalDenial(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.AssignUserRole(t, 1, 1, nil) // actor 1: admin-tier, creates the policy
	p, err := h.CoreService.CreateSoDPolicy(ctx, 1, "no-write-and-audit", "", "secrets.write", "audit.read")
	require.NoError(t, err)

	h.CreateTestUser(t, "grace", 22)
	h.AssignUserRole(t, 22, 4, nil) // viewer -- neither creator nor admin-tier

	errOwned := h.CoreService.DeleteSoDPolicy(ctx, 22, p.ID)
	require.Error(t, errOwned)
	require.True(t, errors.Is(errOwned, core.ErrSoDPermissionDenied),
		"existing-but-foreign policy must classify as ErrSoDPermissionDenied")

	const nonExistentID = 999999
	errMissing := h.CoreService.DeleteSoDPolicy(ctx, 22, nonExistentID)
	require.Error(t, errMissing)
	require.True(t, errors.Is(errMissing, core.ErrSoDPermissionDenied),
		"nonexistent policy id, for a non-admin caller, must ALSO classify as ErrSoDPermissionDenied -- not ErrSoDNotFound")
	require.False(t, errors.Is(errMissing, core.ErrSoDNotFound),
		"a non-admin caller must never observe the not-found classification -- that's the oracle")

	assert.Equal(t, errOwned.Error(), errMissing.Error(),
		"the two denials must be byte-identical, not just the same HTTP status -- #1645 403-for-both requires identical bodies")
}

// FIX-6: the real-404 exception is narrow -- an admin-tier caller, who could
// delete ANY policy regardless of which one this is, gets a genuine
// ErrSoDNotFound for a nonexistent id rather than the generic denial a
// non-admin caller gets. This is the "same standing that would have granted
// access had it existed" condition ADR-096/#1645 requires for the exception
// to apply.
func TestDeleteSoDPolicy_AdminTier_NonExistentGetsRealNotFound(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	ctx := context.Background()

	h.AssignUserRole(t, 1, 1, nil) // actor 1: admin-tier

	const nonExistentID = 999999
	err := h.CoreService.DeleteSoDPolicy(ctx, 1, nonExistentID)
	require.Error(t, err)
	assert.True(t, errors.Is(err, core.ErrSoDNotFound),
		"an admin-tier caller must get the real not-found classification, not the generic denial")
}
