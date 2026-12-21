package core

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The refusal wraps ErrAgentRoleWideningDenied on both role-edit paths.
func TestAgentRoleWidening_SentinelOnBothPaths(t *testing.T) {
	t.Parallel()
	w := newAgentWideningWorld(t)
	agent := w.machine("agent-1", MachineTypeAgent)
	role := w.customRole("agent_reader", "secrets.read")
	w.grant(agent, role)

	err := w.c.AssignPermissionToRole(w.ctx, w.adminID, role.ID, w.perm("roles.assign"), false)
	assert.ErrorIs(t, err, ErrAgentRoleWideningDenied)
	want := []uint{w.perm("secrets.read"), w.perm("roles.assign")}
	_, _, err = w.c.UpdateRole(w.ctx, w.adminID, &models.Role{ID: role.ID, Name: role.Name, Description: "d"}, &want)
	assert.ErrorIs(t, err, ErrAgentRoleWideningDenied)
}

// The grant side is re-checked under the role row lock in the grant's own
// transaction (requireAgentRoleNotAdministrativeOn): a role that turned
// admin-tier is refused to an agent even when the pre-transaction check passed.
// Driven directly on a transaction, since the interleaving cannot be forced
// through AssignMachineRole on SQLite's single connection.
func TestAgentRoleWidening_GrantRecheckedInTransaction(t *testing.T) {
	t.Parallel()
	w := newAgentWideningWorld(t)
	agent := w.machine("agent-1", MachineTypeAgent)
	svc := w.machine("svc-1", MachineTypeService)
	role := w.customRole("late_admin", "secrets.read", "roles.assign")

	err := w.c.storage.WithTransaction(w.ctx, func(tx storage.Storage) error {
		return requireAgentRoleNotAdministrativeOn(w.ctx, tx, agent, role.ID)
	})
	assert.ErrorIs(t, err, ErrAgentAdminRoleDenied)

	err = w.c.storage.WithTransaction(w.ctx, func(tx storage.Storage) error {
		return requireAgentRoleNotAdministrativeOn(w.ctx, tx, svc, role.ID)
	})
	assert.NoError(t, err, "non-agent identities are unaffected")
}
