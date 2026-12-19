package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ADR-061 Amendment 1 §2 b / R7: an `agent` identity may not be granted a role
// that carries the admin bypass or is admin-tier. The refusal is at grant time,
// before any write.
func TestAssignMachineRole_AgentRefusesAdminRole(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	scope := Scope{ProjectID: 1}

	mkRole := func(name string) *models.Role {
		t.Helper()
		folded, err := identity.NewFoldedName(name)
		require.NoError(t, err)
		r, err := st.CreateRole(ctx, folded, name)
		require.NoError(t, err)
		return r
	}
	permID := func(name string) uint {
		t.Helper()
		perms, err := st.ListPermissions(ctx)
		require.NoError(t, err)
		for _, p := range perms {
			if p.Name == name {
				return p.ID
			}
		}
		t.Fatalf("permission %s not seeded", name)
		return 0
	}
	byName := func(name string) *models.Role {
		t.Helper()
		r, err := st.GetRoleByName(ctx, name)
		require.NoError(t, err)
		return r
	}

	// The four adminRoleNames. super_admin is not seeded by BootstrapSystem; the
	// other three are (the seeded ones carry the ADR-084 bypass flag).
	adminRoles := map[string]*models.Role{
		"super_admin":   mkRole("super_admin"),
		"admin":         byName("admin"),
		"system_admin":  byName("system_admin"),
		"project_admin": byName("project_admin"),
	}
	// A custom role with the bypass flag, under a name adminRoleNames does not know.
	bypass := mkRole("custom_bypass")
	require.NoError(t, st.SetRoleBypassesPermissionChecks(ctx, bypass.ID, true))
	// A custom admin-tier bundle: no flag, no admin name, but it bundles roles.assign.
	bundle := mkRole("custom_admin_bundle")
	require.NoError(t, st.AssignPermissionToRole(ctx, bundle.ID, permID("roles.assign")))

	refused := map[string]*models.Role{
		"custom role with the bypass flag": bypass,
		"custom admin-tier bundle":         bundle,
	}
	for n, r := range adminRoles {
		refused["admin-bypass role "+n] = r
	}

	agent, err := c.CreateMachineIdentity(ctx, 1, "agent-1", MachineTypeAgent, "", "", 0, 0)
	require.NoError(t, err)

	for name, role := range refused {
		t.Run("agent refused "+name, func(t *testing.T) {
			before := countAuditEvents(t, c, "machine_identity.role_granted")
			err := c.AssignMachineRole(ctx, agent.ID, role.ID, scope, 0, false)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrAgentAdminRoleDenied)
			assert.ErrorIs(t, err, ErrPermissionDenied, "a refusal maps like any other authorization refusal")
			assert.Contains(t, err.Error(), "an agent identity cannot hold an administrative role; grant project_agent and, where a static value is needed, project_agent_static_values")
			roles, gerr := st.GetMachineRoles(ctx, agent.ID)
			require.NoError(t, gerr)
			assert.Empty(t, roles, "no grant is written")
			assert.Equal(t, before, countAuditEvents(t, c, "machine_identity.role_granted"), "no role_granted row is written")
		})
	}

	t.Run("agent allowed project_agent and project_agent_static_values", func(t *testing.T) {
		for _, name := range []string{"project_agent", "project_agent_static_values"} {
			require.NoError(t, c.AssignMachineRole(ctx, agent.ID, byName(name).ID, scope, 0, false), name)
		}
		roles, err := st.GetMachineRoles(ctx, agent.ID)
		require.NoError(t, err)
		var names []string
		for _, r := range roles {
			names = append(names, r.Name)
		}
		assert.ElementsMatch(t, []string{"project_agent", "project_agent_static_values"}, names)
	})

	// A non-agent identity is unchanged: the same project-scope grants still pass
	// (the global-only legacy roles are refused for everyone by the scope rule,
	// never by the agent rule).
	t.Run("service identity unchanged", func(t *testing.T) {
		svc, err := c.CreateMachineIdentity(ctx, 1, "svc-1", MachineTypeService, "", "", 0, 0)
		require.NoError(t, err)
		for name, role := range map[string]*models.Role{
			"project_admin": adminRoles["project_admin"], "custom_bypass": bypass, "custom_admin_bundle": bundle,
		} {
			require.NoError(t, c.AssignMachineRole(ctx, svc.ID, role.ID, scope, 0, false), name)
		}
		for name, role := range map[string]*models.Role{
			"super_admin": adminRoles["super_admin"], "admin": adminRoles["admin"], "system_admin": adminRoles["system_admin"],
		} {
			err := c.AssignMachineRole(ctx, svc.ID, role.ID, scope, 0, false)
			assert.NotErrorIs(t, err, ErrAgentAdminRoleDenied, name)
		}
	})
}
