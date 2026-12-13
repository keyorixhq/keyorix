// authz_core_gate_parity_group_expiry_test.go — #4161 follow-up: POST
// /api/v1/groups/{id}/roles routes a request carrying expires_at to
// AssignGroupRoleWithExpiry instead of AssignRoleToGroup. The route gate core
// decides for the permanent grant (users.read + roles.assign, global) must hold
// on the time-bound branch of the same route too, or a direct core caller gets a
// JIT group grant the permanent path refuses.
package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// TestCoreGateParity_AssignGroupRoleWithExpiry: denied is a project_admin of
// project A (roles.assign and users.read at A only, nothing global), the same
// principal group.role.assign refuses; admitted is the bootstrap admin.
func TestCoreGateParity_AssignGroupRoleWithExpiry(t *testing.T) {
	runGateCases(t, func(w *parityWorld) []gateCase {
		ctx := w.ctx
		return []gateCase{
			{op: "group.role.assign.expiry", deniedBy: w.padminA, allowedBy: w.admin, run: func(a string) func(uint) error {
				g := w.group("parity-grole-exp-" + a)
				return func(actor uint) error {
					return w.c.AssignGroupRoleWithExpiry(ctx, actor, g.ID, w.viewerRoleID, Scope{ProjectID: w.projA}, time.Now().Add(time.Hour), false)
				}
			}},
		}
	})
}

// TestCoreGateParity_AssignGroupRoleWithExpiry_Machine: the same route driven by
// a directly-authenticated machine, with ctx built as the REST handler and the
// auth middleware build it (machine actor tag, WithSelfMachineGranter, actorID 0,
// actorIsMachine). A machine holding project_admin at A only passes the granter
// ceiling at A but not the global route gate, so core refuses it; granted exactly
// users.read and roles.assign globally, the same machine succeeds.
func TestCoreGateParity_AssignGroupRoleWithExpiry_Machine(t *testing.T) {
	w := newParityWorld(t)
	mid := seedMachineWithRole(t, w.st, "project_admin", storage.Scope{ProjectID: w.projA})
	ctx := WithSelfMachineGranter(WithMachineActor(WithActorType(w.ctx, ActorTypeMachine), mid), mid)
	assign := func(name string) error {
		g := w.group(name)
		return w.c.AssignGroupRoleWithExpiry(ctx, 0, g.ID, w.viewerRoleID, Scope{ProjectID: w.projA}, time.Now().Add(time.Hour), true)
	}

	err := assign("parity-grole-exp-machine-denied")
	require.Error(t, err, "core allowed a machine the route gate refuses")
	require.ErrorIs(t, err, ErrPermissionDenied)

	gate := w.customRole("parity-grole-exp-machine-gate")
	w.grantToRole(gate, permUsersRead, permRolesAssign)
	require.NoError(t, w.st.AssignMachineRole(w.ctx, mid, gate.ID, storage.Scope{}))
	require.NoError(t, assign("parity-grole-exp-machine-gated"),
		"the machine must lack only the route gate (with it granted, core must allow)")
}
