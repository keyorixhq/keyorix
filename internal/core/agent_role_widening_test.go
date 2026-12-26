package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5811 (ADR-061 Amendment 1 §2 b): the agent admin-tier rule held only at grant
// time. A role an agent already holds could later gain an admin-tier permission
// through AssignPermissionToRole (built-in roles included, ADR-044) or UpdateRole,
// and the agent then held that power. These tests pin the edit-time refusal.
// They use only API that predates the fix (the red/green proof runs them against
// the pre-fix tree); the sentinel and the in-transaction grant check are in
// agent_role_widening_sentinel_test.go.

type agentWideningWorld struct {
	t       *testing.T
	ctx     context.Context
	c       *KeyorixCore
	adminID uint
	scope   Scope
	perms   map[string]uint
}

func newAgentWideningWorld(t *testing.T) *agentWideningWorld {
	t.Helper()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	all, err := st.ListPermissions(ctx)
	require.NoError(t, err)
	perms := make(map[string]uint, len(all))
	for _, p := range all {
		perms[p.Name] = p.ID
	}
	return &agentWideningWorld{t: t, ctx: ctx, c: c, adminID: admin.ID, scope: Scope{ProjectID: 1}, perms: perms}
}

func (w *agentWideningWorld) machine(name, typ string) *models.MachineIdentity {
	w.t.Helper()
	m, err := w.c.CreateMachineIdentity(w.ctx, 1, name, typ, "", "", 0, 0)
	require.NoError(w.t, err)
	return m
}

func (w *agentWideningWorld) customRole(name string, perms ...string) *models.Role {
	w.t.Helper()
	ids := make([]uint, 0, len(perms))
	for _, p := range perms {
		ids = append(ids, w.perm(p))
	}
	r, _, err := w.c.CreateRole(w.ctx, w.adminID, name, name, ids)
	require.NoError(w.t, err)
	return r
}

func (w *agentWideningWorld) perm(name string) uint {
	w.t.Helper()
	id, ok := w.perms[name]
	require.True(w.t, ok, "permission %s not seeded", name)
	return id
}

func (w *agentWideningWorld) grant(m *models.MachineIdentity, r *models.Role) {
	w.t.Helper()
	require.NoError(w.t, w.c.AssignMachineRole(w.ctx, m.ID, r.ID, w.scope, 0, false))
}

func (w *agentWideningWorld) roleHas(r *models.Role, perm string) bool {
	w.t.Helper()
	perms, err := w.c.storage.GetRolePermissions(w.ctx, r.ID)
	require.NoError(w.t, err)
	for _, p := range perms {
		if p.Name == perm {
			return true
		}
	}
	return false
}

func (w *agentWideningWorld) agentMay(m *models.MachineIdentity, perm string) bool {
	w.t.Helper()
	ok, err := w.c.AuthorizePrincipal(w.ctx, ActorTypeMachine, m.ID, perm, w.scope)
	require.NoError(w.t, err)
	return ok
}

func (w *agentWideningWorld) requireWideningRefused(err error, role, perm, holders string) {
	w.t.Helper()
	require.Error(w.t, err)
	assert.ErrorIs(w.t, err, ErrPermissionDenied, "maps like any other authorization refusal")
	assert.Contains(w.t, err.Error(), "cannot add "+perm+" to role \""+role+"\": the role is held by "+holders+
		" and an agent identity cannot hold an administrative permission; remove the role from those agents first, or add the permission to a role no agent holds")
}

// The reproduction from the issue, through AssignPermissionToRole: a custom role
// and the built-in project_agent, each held by an agent.
func TestAgentRoleWidening_AssignPermissionToRoleRefused(t *testing.T) {
	t.Parallel()
	w := newAgentWideningWorld(t)
	agent := w.machine("agent-1", MachineTypeAgent)
	agent2 := w.machine("agent-2", MachineTypeAgent)

	custom := w.customRole("agent_reader", "secrets.read")
	w.grant(agent, custom)
	builtin, err := w.c.storage.GetRoleByName(w.ctx, roleProjectAgent)
	require.NoError(t, err)
	w.grant(agent, builtin)
	w.grant(agent2, builtin)

	for _, tc := range []struct {
		role    *models.Role
		perm    string
		holders string
	}{
		{custom, "roles.assign", "1 agent identity"},
		{builtin, "secrets.delete", "2 agent identities"},
	} {
		t.Run(tc.role.Name+"+"+tc.perm, func(t *testing.T) {
			before := countAuditEvents(t, w.c, "permission.assigned")
			err := w.c.AssignPermissionToRole(w.ctx, w.adminID, tc.role.ID, w.perm(tc.perm), false)
			w.requireWideningRefused(err, tc.role.Name, tc.perm, tc.holders)
			assert.False(t, w.roleHas(tc.role, tc.perm), "the permission is not added")
			assert.False(t, w.agentMay(agent, tc.perm), "the agent does not gain it")
			assert.Equal(t, before, countAuditEvents(t, w.c, "permission.assigned"), "no permission.assigned row")
		})
	}

	// The system pseudo-actor (startup reconcile) is held to the same rule.
	t.Run("system actor", func(t *testing.T) {
		err := w.c.AssignPermissionToRole(w.ctx, 0, custom.ID, w.perm("users.write"), false)
		w.requireWideningRefused(err, custom.Name, "users.write", "1 agent identity")
	})
}

// UpdateRole: adding an admin-tier permission to a role an agent holds is
// refused; a mixed update keeps its removal (committed first, owed: the split
// MERGE-FIX-3482K defines) and refuses the addition.
func TestAgentRoleWidening_UpdateRoleRefused(t *testing.T) {
	t.Parallel()
	w := newAgentWideningWorld(t)
	agent := w.machine("agent-1", MachineTypeAgent)
	role := w.customRole("agent_rw", "secrets.read", "dynamic_secrets.lease")
	w.grant(agent, role)

	t.Run("add only", func(t *testing.T) {
		want := []uint{w.perm("secrets.read"), w.perm("dynamic_secrets.lease"), w.perm("roles.write")}
		_, _, err := w.c.UpdateRole(w.ctx, w.adminID, &models.Role{ID: role.ID, Name: role.Name, Description: "wider"}, &want)
		w.requireWideningRefused(err, role.Name, "roles.write", "1 agent identity")
		assert.NotContains(t, err.Error(), "storage", "a policy refusal, not reported as a storage failure")
		assert.False(t, w.roleHas(role, "roles.write"))
		assert.False(t, w.agentMay(agent, "roles.write"))
	})

	t.Run("remove and add", func(t *testing.T) {
		want := []uint{w.perm("secrets.read"), w.perm("secrets.delete")}
		_, _, err := w.c.UpdateRole(w.ctx, w.adminID, &models.Role{ID: role.ID, Name: role.Name, Description: "wider"}, &want)
		w.requireWideningRefused(err, role.Name, "secrets.delete", "1 agent identity")
		assert.ErrorIs(t, err, ErrMutationPartiallyApplied)
		assert.False(t, w.roleHas(role, "dynamic_secrets.lease"), "the removal committed")
		assert.False(t, w.roleHas(role, "secrets.delete"), "the addition did not")
		assert.False(t, w.agentMay(agent, "secrets.delete"))
	})
}

// What stays allowed: a non-administrative addition to a role an agent holds,
// an admin-tier addition to a role only a non-agent machine or nobody holds,
// and the same addition once the agent's grant is removed.
func TestAgentRoleWidening_UnaffectedEditsAllowed(t *testing.T) {
	t.Parallel()
	w := newAgentWideningWorld(t)
	agent := w.machine("agent-1", MachineTypeAgent)
	svc := w.machine("svc-1", MachineTypeService)

	held := w.customRole("agent_held", "secrets.read")
	w.grant(agent, held)
	require.NoError(t, w.c.AssignPermissionToRole(w.ctx, w.adminID, held.ID, w.perm("dynamic_secrets.lease"), false),
		"a non-administrative permission")
	assert.True(t, w.agentMay(agent, "dynamic_secrets.lease"))

	svcRole := w.customRole("service_held", "secrets.read")
	w.grant(svc, svcRole)
	require.NoError(t, w.c.AssignPermissionToRole(w.ctx, w.adminID, svcRole.ID, w.perm("secrets.delete"), false),
		"held by a service identity only")
	assert.True(t, w.agentMay(svc, "secrets.delete"), "non-agent machine behaviour unchanged")

	unheld := w.customRole("unheld", "secrets.read")
	want := []uint{w.perm("secrets.read"), w.perm("roles.assign")}
	_, _, err := w.c.UpdateRole(w.ctx, w.adminID, &models.Role{ID: unheld.ID, Name: unheld.Name, Description: "d"}, &want)
	require.NoError(t, err, "held by nobody")

	require.NoError(t, w.c.RemoveMachineRole(w.ctx, agent.ID, held.ID, w.scope, w.adminID))
	require.NoError(t, w.c.AssignPermissionToRole(w.ctx, w.adminID, held.ID, w.perm("secrets.delete"), false),
		"allowed once no agent holds the role")
}
