package core

// concurrency_agent_grant_vs_widening_postgres_test.go — CORE-AUTHZ-LOWS-1 item 3. An `agent`
// identity never holds an administrative role (ADR-061 Amendment 1 §2 b). Two writers can break
// that between them without either one doing anything wrong in isolation: AssignMachineRole of
// a still-harmless role to an agent (its admin-tier check reads the role's permissions), and a
// role edit that adds an administrative permission to that same role (its check reads which
// agents hold the role). Each reads the other's row before the other has committed.
// requireAgentRoleNotAdministrativeOn (the grant side) and requireNoAgentHoldsAdminWidening
// (the edit side) both run under the role row lock for exactly this reason (#5811).
//
// Two replicas, each with its own *gorm.DB (own LocalStorage, own KeyorixCore) into one real
// Postgres database; the ordering is forced with the GUARD-5 sync points. The assertion is on the
// EFFECT, read from a third connection: the agent never holds a role that carries an
// administrative permission. The return values of the two calls are logged, never asserted as
// the proof (a swallowed error returns success at every layer).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestConcurrency_AgentRoleGrantVsWidening_CrossReplicaPostgres_AgentNeverHoldsAdminRole(t *testing.T) {
	for _, order := range []interleaveOrder{orderABAcAa, orderBABcBa} {
		t.Run(string(order), func(t *testing.T) {
			t.Parallel()
			require.NoError(t, i18n.InitializeForTesting())
			base := pgTestDSN(t)
			dsn := pgMigratedDatabaseDSN(t, base)
			ctx := context.Background()

			setupCore := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
			setupCore.SetBootstrapToken("agent-widening-race-token")
			bootRes, err := setupCore.BootstrapSystem(ctx, &BootstrapRequest{
				Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!",
				DisplayName: "Admin", Token: "agent-widening-race-token",
			})
			require.NoError(t, err)
			adminID := bootRes.User.ID

			proj, err := setupCore.CreateProject(ctx, "agent-widening-race-project", "")
			require.NoError(t, err)

			perms, err := setupCore.ListPermissions(ctx)
			require.NoError(t, err)
			permID := map[string]uint{}
			for _, p := range perms {
				permID[p.Name] = p.ID
			}
			require.NotZero(t, permID["secrets.read"], "secrets.read must be seeded")
			require.NotZero(t, permID["roles.assign"], "roles.assign must be seeded")

			// A role that is harmless today, and the administrative permission an edit adds to it.
			role, _, err := setupCore.CreateRole(ctx, adminID, "agent-widening-race-role", "harmless today", []uint{permID["secrets.read"]})
			require.NoError(t, err)
			agent, err := setupCore.CreateMachineIdentity(ctx, proj.ID, "agent-widening-race", MachineTypeAgent, "", "", adminID, 0)
			require.NoError(t, err)
			require.Equal(t, MachineTypeAgent, agent.IdentityType)

			dbA, dbB := pgOpen(t, dsn), pgOpen(t, dsn)
			coreA := NewKeyorixCore(localstore.NewLocalStorage(dbA))
			coreB := NewKeyorixCore(localstore.NewLocalStorage(dbB))
			scope := Scope{ProjectID: proj.ID}

			// A: grant the role to the agent. B: add the administrative permission to the role.
			spA := newSyncPoint(t, dbA, "AssignMachineRole", "create", "machine_identity_roles")
			spB := newSyncPoint(t, dbB, "AssignPermissionToRole", "create", "role_permissions")
			res := runInterleavingTimeout(t, order, spA, spB,
				func() error { return coreA.AssignMachineRole(ctx, agent.ID, role.ID, scope, adminID, false) },
				func() error {
					return coreB.AssignPermissionToRole(ctx, adminID, role.ID, permID["roles.assign"], false)
				},
				raceInterleaveArrival,
			)
			t.Logf("%s", res)
			// The first replica of the ordering must have been parked between its check and its write,
			// or the second one never raced inside the window.
			if order == orderABAcAa {
				require.True(t, spA.fired(), "the grant must be parked at its machine_identity_roles INSERT")
			} else {
				require.True(t, spB.fired(), "the role edit must be parked at its role_permissions INSERT")
			}

			// The effect, from a fresh connection independent of both replicas.
			verifier := localstore.NewLocalStorage(pgOpen(t, dsn))
			var held []uint
			require.NoError(t, pgOpen(t, dsn).WithContext(ctx).Model(&models.MachineIdentityRole{}).
				Where("machine_identity_id = ?", agent.ID).Pluck("role_id", &held).Error)
			rolePerms, err := verifier.GetRolePermissions(ctx, role.ID)
			require.NoError(t, err)
			holds := len(held) > 0
			admin := roleGrantsAgentForbiddenPermission(rolePerms)
			t.Logf("agent holds the role=%v, role carries an administrative permission=%v", holds, admin)

			assert.False(t, holds && admin, "AGENT ADMIN BYPASS: the agent identity holds a role that carries an administrative permission "+
				"(grant err=%v, role edit err=%v): each writer passed a check that did not see the other", res.ErrA, res.ErrB)
			// One of the two must have landed: a refusal of both would also pass the line above.
			assert.True(t, holds || admin, "at least one of the two racing writes must have landed")
		})
	}
}
