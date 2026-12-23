package core

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ADR-061 Amendment 1 §2/§6: the two permissions and the two built-in agent
// roles exist after a fresh boot and after the reconcile on an upgraded
// database, and no other role changes.

var agentPermissionNames = []string{"secrets.release_to_agent", "dynamic_secrets.lease"}

// legacyBuiltinRoleNames is the role set a database seeded before the agent
// roles holds (defaultRoles minus the two new entries), written out so a change
// to an existing role's name fails here.
var legacyBuiltinRoleNames = []string{
	"admin", "alert_operator", "editor", "project_admin", "project_auditor",
	"project_developer", "project_viewer", "system_admin", "system_auditor",
	"system_viewer", "viewer",
}

func rolePermNames(t *testing.T, c *KeyorixCore, role string) []string {
	t.Helper()
	r, err := c.storage.GetRoleByName(context.Background(), role)
	require.NoError(t, err, "role %s", role)
	perms, err := c.storage.GetRolePermissions(context.Background(), r.ID)
	require.NoError(t, err)
	names := make([]string, 0, len(perms))
	for _, p := range perms {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	return names
}

// allRolePerms maps every role name to its sorted permission names.
func allRolePerms(t *testing.T, c *KeyorixCore) map[string][]string {
	t.Helper()
	roles, err := c.storage.ListRoles(context.Background())
	require.NoError(t, err)
	out := make(map[string][]string, len(roles))
	for _, r := range roles {
		out[r.Name] = rolePermNames(t, c, r.Name)
	}
	return out
}

func TestBootstrapSeedsAgentPermissionsAndRoles(t *testing.T) {
	t.Parallel()
	c, _ := newBootstrappedCore(t)
	ctx := context.Background()

	perms, err := c.storage.ListPermissions(ctx)
	require.NoError(t, err)
	byName := map[string][2]string{}
	for _, p := range perms {
		byName[p.Name] = [2]string{p.Resource, p.Action}
	}
	assert.Equal(t, [2]string{"secrets", "release_to_agent"}, byName["secrets.release_to_agent"])
	assert.Equal(t, [2]string{"dynamic_secrets", "lease"}, byName["dynamic_secrets.lease"])

	assert.Equal(t, []string{"dynamic_secrets.lease", "secrets.read"}, rolePermNames(t, c, "project_agent"))
	assert.Equal(t, []string{"secrets.release_to_agent"}, rolePermNames(t, c, "project_agent_static_values"))

	for _, name := range []string{"project_agent", "project_agent_static_values"} {
		r, err := c.storage.GetRoleByName(ctx, name)
		require.NoError(t, err)
		assert.Equal(t, "project", r.AssignableScope, "%s is assigned at a project", name)
		assert.False(t, r.BypassesPermissionChecks, "%s carries no admin bypass", name)
		assert.True(t, IsBuiltinRole(name), "%s must not be deletable", name)
	}

	// No other role gained either permission, and the legacy role names are unchanged.
	for role, held := range allRolePerms(t, c) {
		if role == "project_agent" || role == "project_agent_static_values" {
			continue
		}
		for _, p := range agentPermissionNames {
			assert.NotContains(t, held, p, "role %s must not hold %s", role, p)
		}
	}
	got := make([]string, 0)
	for role := range allRolePerms(t, c) {
		if !slices.Contains([]string{"project_agent", "project_agent_static_values"}, role) {
			got = append(got, role)
		}
	}
	assert.ElementsMatch(t, legacyBuiltinRoleNames, got)
}

// seedPreAgentCatalog simulates an install bootstrapped before ADR-061
// Amendment 1: every canonical permission and role except the two agent
// permissions and roles.
func seedPreAgentCatalog(t *testing.T, c *KeyorixCore, db *gorm.DB) {
	t.Helper()
	ctx := context.Background()
	isNew := func(n string) bool { return slices.Contains(agentPermissionNames, n) }
	for _, def := range defaultPermissions {
		if isNew(def.Name) {
			continue
		}
		_, err := c.storage.CreatePermission(ctx, &models.Permission{Name: def.Name, Description: def.Description, Resource: def.Resource, Action: def.Action})
		require.NoError(t, err)
	}
	for _, rdef := range defaultRoles {
		if slices.Contains(agentRoleNames, rdef.Name) {
			continue
		}
		folded, err := identity.NewFoldedName(rdef.Name)
		require.NoError(t, err)
		role, err := c.storage.CreateRole(ctx, folded, rdef.Description)
		require.NoError(t, err)
		for _, permName := range rdef.Permissions {
			var p models.Permission
			require.NoError(t, db.Where("name = ?", permName).First(&p).Error)
			require.NoError(t, c.storage.AssignPermissionToRole(ctx, role.ID, p.ID))
		}
	}
}

func TestReconcileRBAC_SeedsAgentPermissionsAndRolesOnUpgradedInstall(t *testing.T) {
	t.Parallel()
	c, db := newRBACReconcileCore(t)
	seedPreAgentCatalog(t, c, db)
	ctx := context.Background()

	before := allRolePerms(t, c)
	_, err := c.storage.GetRoleByName(ctx, "project_agent")
	require.Error(t, err, "precondition: the upgraded install has no project_agent role")

	require.NoError(t, c.ReconcileRBACPermissions(ctx))

	assert.Equal(t, []string{"dynamic_secrets.lease", "secrets.read"}, rolePermNames(t, c, "project_agent"))
	assert.Equal(t, []string{"secrets.release_to_agent"}, rolePermNames(t, c, "project_agent_static_values"))
	for _, name := range []string{"project_agent", "project_agent_static_values"} {
		r, err := c.storage.GetRoleByName(ctx, name)
		require.NoError(t, err)
		assert.Equal(t, "project", r.AssignableScope)
		assert.False(t, r.BypassesPermissionChecks)
	}
	perms, err := c.storage.ListPermissions(ctx)
	require.NoError(t, err)
	have := map[string]bool{}
	for _, p := range perms {
		have[p.Name] = true
	}
	for _, p := range agentPermissionNames {
		assert.True(t, have[p], "permission %s seeded", p)
	}

	// Every pre-existing role is exactly as it was: same names, same permissions.
	after := allRolePerms(t, c)
	delete(after, "project_agent")
	delete(after, "project_agent_static_values")
	assert.Equal(t, before, after, "the reconcile changes no other role")

	// A second run changes nothing.
	again := allRolePerms(t, c)
	require.NoError(t, c.ReconcileRBACPermissions(ctx))
	assert.Equal(t, again, allRolePerms(t, c), "idempotent")
}

// An operator's edit to a seeded agent role is never reverted by a later run.
func TestReconcileRBAC_DoesNotClobberExistingAgentRole(t *testing.T) {
	t.Parallel()
	c, db := newRBACReconcileCore(t)
	seedPreAgentCatalog(t, c, db)
	ctx := context.Background()
	require.NoError(t, c.ReconcileRBACPermissions(ctx))

	role, err := c.storage.GetRoleByName(ctx, "project_agent")
	require.NoError(t, err)
	var lease models.Permission
	require.NoError(t, db.Where("name = ?", "dynamic_secrets.lease").First(&lease).Error)
	require.NoError(t, c.storage.RemovePermissionFromRole(ctx, role.ID, lease.ID))

	require.NoError(t, c.ReconcileRBACPermissions(ctx))
	assert.Equal(t, []string{"secrets.read"}, rolePermNames(t, c, "project_agent"), "an operator's removal stays removed")
}
