package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"gorm.io/gorm"
)

// agentWideningRace is the fixture for the forced two-replica interleavings of
// an agent role grant (AssignMachineRole) against a role widening
// (AssignPermissionToRole) on the same role (#5811, ADR-061 Amendment 1 §2 b).
// Two independent cores, each on its own connection into one real Postgres
// schema, plus a fresh-connection verifier.
type agentWideningRace struct {
	ctx           context.Context
	coreA, coreB  *KeyorixCore
	dbA, dbB      *gorm.DB
	verifier      *gorm.DB
	adminID       uint
	scope         Scope
	rolesAssignID uint
	agentID       uint
	roleID        uint
}

// newAgentWideningRace builds a role that holds only secrets.read (so the
// pre-transaction agent check passes for it) and an agent identity that holds
// nothing yet.
func newAgentWideningRace(t *testing.T) *agentWideningRace {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))

	setupDB := pgOpen(t, dsn)
	require.NoError(t, setupDB.AutoMigrate(sodGrantModels...))
	setup := NewKeyorixCore(localstore.NewLocalStorage(setupDB))
	setup.SetBootstrapToken("agent-widening-race-token")
	ctx := context.Background()

	boot, err := setup.BootstrapSystem(ctx, &BootstrapRequest{
		Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
		DisplayName: "Admin", Token: "agent-widening-race-token",
	})
	require.NoError(t, err)
	proj, err := setup.CreateProject(ctx, "agent-widening-race-project", "")
	require.NoError(t, err)

	perms, err := setup.ListPermissions(ctx)
	require.NoError(t, err)
	var secretsReadID, rolesAssignID uint
	for _, p := range perms {
		switch p.Name {
		case "secrets.read":
			secretsReadID = p.ID
		case "roles.assign":
			rolesAssignID = p.ID
		}
	}
	require.NotZero(t, secretsReadID, "secrets.read must be seeded")
	require.NotZero(t, rolesAssignID, "roles.assign must be seeded")

	role, _, err := setup.CreateRole(ctx, boot.User.ID, "agent-widening-race-role", "reader", []uint{secretsReadID})
	require.NoError(t, err)
	agent, err := setup.CreateMachineIdentity(ctx, proj.ID, "agent-widening-race-agent", MachineTypeAgent, "", "", boot.User.ID, 0)
	require.NoError(t, err)

	dbA, dbB := pgOpen(t, dsn), pgOpen(t, dsn)
	return &agentWideningRace{
		ctx:           ctx,
		coreA:         NewKeyorixCore(localstore.NewLocalStorage(dbA)),
		coreB:         NewKeyorixCore(localstore.NewLocalStorage(dbB)),
		dbA:           dbA,
		dbB:           dbB,
		verifier:      pgOpen(t, dsn),
		adminID:       boot.User.ID,
		scope:         Scope{ProjectID: proj.ID},
		rolesAssignID: rolesAssignID,
		agentID:       agent.ID,
		roleID:        role.ID,
	}
}

func (f *agentWideningRace) grant(c *KeyorixCore) error {
	return c.AssignMachineRole(f.ctx, f.agentID, f.roleID, f.scope, f.adminID, false)
}

func (f *agentWideningRace) widen(c *KeyorixCore) error {
	return c.AssignPermissionToRole(f.ctx, f.adminID, f.roleID, f.rolesAssignID, false)
}

// agentHoldsRole and roleHasRolesAssign read the committed rows through a
// connection that is neither racing replica's.
func (f *agentWideningRace) agentHoldsRole(t *testing.T) bool {
	t.Helper()
	var n int64
	require.NoError(t, f.verifier.WithContext(f.ctx).Model(&models.MachineIdentityRole{}).
		Where("machine_identity_id = ? AND role_id = ?", f.agentID, f.roleID).Count(&n).Error)
	return n > 0
}

func (f *agentWideningRace) roleHasRolesAssign(t *testing.T) bool {
	t.Helper()
	var n int64
	require.NoError(t, f.verifier.WithContext(f.ctx).Model(&models.RolePermission{}).
		Where("role_id = ? AND permission_id = ?", f.roleID, f.rolesAssignID).Count(&n).Error)
	return n > 0
}

// TestConcurrency_AgentRoleGrantVsWidening_CrossReplicaPostgres forces the two
// interleavings of INV-CORE-agent-role-widening-refused through the real
// AssignMachineRole and AssignPermissionToRole, on two connections. The
// unit-level TestAgentRoleWidening_GrantRecheckedInTransaction only calls the
// in-transaction helper on a transaction; this proves the helper is wired into
// the grant and that it serializes against a widening, so a grant and a widening
// cannot both pass on each other's stale state and leave an agent holding an
// administrative role.
//
// Both orderings use RACE-INTERLEAVE-1's orderABAcAa: A is parked at its own
// write with its transaction open, B starts. Serialized (the role row lock), B
// cannot reach its write while A is parked, so the driver reports Degraded, A is
// released, and B's check then runs against A's committed state and refuses.
// Unserialized, B reaches its write too and both commit.
func TestConcurrency_AgentRoleGrantVsWidening_CrossReplicaPostgres(t *testing.T) {
	t.Parallel()

	t.Run("widening parked, grant is the loser", func(t *testing.T) {
		f := newAgentWideningRace(t)
		spA := newSyncPoint(t, f.dbA, "AssignPermissionToRole", "create", "role_permissions")
		spB := newSyncPoint(t, f.dbB, "AssignMachineRole", "create", "machine_identity_roles")
		res := runInterleavingTimeout(t, orderABAcAa, spA, spB,
			func() error { return f.widen(f.coreA) },
			func() error { return f.grant(f.coreB) },
			raceInterleaveArrival,
		)
		t.Logf("%s", res)
		require.True(t, spA.fired(), "the widening must be parked at its write, with the role row locked, or the grant never raced inside the window")
		require.NoError(t, res.ErrA, "the widening checked first (no agent holds the role yet) and must win")
		assert.ErrorIs(t, res.ErrB, ErrAgentAdminRoleDenied, "the grant must be refused by the in-transaction check, run after the widening committed")

		assert.True(t, f.roleHasRolesAssign(t), "the widening committed")
		assert.False(t, f.agentHoldsRole(t), "no widened grant may be left behind: the agent must not hold a role that now carries roles.assign")
	})

	t.Run("grant parked, widening is the loser", func(t *testing.T) {
		f := newAgentWideningRace(t)
		spA := newSyncPoint(t, f.dbA, "AssignMachineRole", "create", "machine_identity_roles")
		spB := newSyncPoint(t, f.dbB, "AssignPermissionToRole", "create", "role_permissions")
		res := runInterleavingTimeout(t, orderABAcAa, spA, spB,
			func() error { return f.grant(f.coreA) },
			func() error { return f.widen(f.coreB) },
			raceInterleaveArrival,
		)
		t.Logf("%s", res)
		require.True(t, spA.fired(), "the grant must be parked at its write, with the role row locked, or the widening never raced inside the window")
		require.NoError(t, res.ErrA, "the grant checked first on a non-administrative role and must win")
		assert.ErrorIs(t, res.ErrB, ErrAgentRoleWideningDenied, "the widening must be refused, run after the grant committed")

		assert.True(t, f.agentHoldsRole(t), "the grant committed")
		assert.False(t, f.roleHasRolesAssign(t), "no widened role may be left behind: a role an agent holds must not gain roles.assign")
	})
}
