package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAgentLease_IdRouteNeedsLiteralLeasePermission: the by-id issue route (REST
// configs/{id}/issue and gRPC IssueLease both end in core.IssueLease) follows the
// by-reference rules for agents (owner decision 2026-12-25): an agent needs a role
// listing dynamic_secrets.lease at the config's scope, secrets.write alone is not
// enough, and a non-agent carrying the keyorix-mcp claim is refused. Asserted on
// the effect: nothing is minted.
func TestAgentLease_IdRouteNeedsLiteralLeasePermission(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	c.SetAuthEncryptor(enc)
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
	proj, err := st.CreateProject(ctx, &models.Project{Name: "agent-lease-id-route"})
	require.NoError(t, err)
	env, err := st.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: proj.ID})
	require.NoError(t, err)
	cfg, err := c.CreateDynamicSecretConfig(ctx, &CreateDynamicSecretConfigRequest{
		Name: "pg-ro", ProjectID: proj.ID, EnvironmentID: env.ID, BackendType: "postgres",
		AdminDSN: adminDSNPlain, CreationTemplate: "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
		DefaultTTLSeconds: 3600, MaxTTLSeconds: 7200, CreatedBy: "admin", ActorID: admin.ID,
	})
	require.NoError(t, err)

	perms, err := st.ListPermissions(ctx)
	require.NoError(t, err)
	writeOnly := mkRoleWithPerms(t, st, "custom_secrets_write", perms, "secrets.write")
	scope := storage.Scope{ProjectID: proj.ID}
	mkMachine := func(name, typ string, role *models.Role) *models.MachineIdentity {
		t.Helper()
		m, err := c.CreateMachineIdentity(ctx, proj.ID, name, typ, "", "", 0, 0)
		require.NoError(t, err)
		// Straight to storage: the shape of a grant written before the agent
		// secrets.write refusal, which the id route must still hold back.
		require.NoError(t, st.AssignMachineRole(ctx, m.ID, role.ID, scope))
		return m
	}
	agent := mkMachine("agent-write-only", MachineTypeAgent, writeOnly)
	svc := mkMachine("svc-write-only", MachineTypeService, writeOnly)

	t.Run("agent with secrets.write only is refused and nothing is minted", func(t *testing.T) {
		_, err := c.IssueLease(machineCtx(agent), cfg.ID, 0, 0)
		assert.ErrorIs(t, err, ErrPermissionDenied)
		assert.Empty(t, fake.Issued, "effect, not just the return value")
	})

	t.Run("agent with dynamic_secrets.lease is served", func(t *testing.T) {
		leaser := mkMachine("agent-lease", MachineTypeAgent, mustRole(t, st, "project_agent"))
		_, err := c.IssueLease(machineCtx(leaser), cfg.ID, 0, 0)
		require.NoError(t, err)
		assert.Len(t, fake.Issued, 1)
	})

	t.Run("a service identity with the same secrets.write role still issues", func(t *testing.T) {
		before := len(fake.Issued)
		_, err := c.IssueLease(machineCtx(svc), cfg.ID, 0, 0)
		require.NoError(t, err)
		assert.Len(t, fake.Issued, before+1)
	})

	t.Run("a non-agent token carrying the keyorix-mcp claim is refused", func(t *testing.T) {
		before := len(fake.Issued)
		_, err := c.IssueLease(WithKeyorixClient(machineCtx(svc), "keyorix-mcp/1.0"), cfg.ID, 0, 0)
		assert.ErrorIs(t, err, ErrMcpRequiresAgentIdentity)
		_, err = c.IssueLease(WithKeyorixClient(context.Background(), "keyorix-mcp/1.0"), cfg.ID, 0, admin.ID)
		assert.ErrorIs(t, err, ErrMcpRequiresAgentIdentity)
		assert.Len(t, fake.Issued, before, "nothing minted on a refusal")
	})

	t.Run("a machine actor with no identity type is refused", func(t *testing.T) {
		before := len(fake.Issued)
		untyped := WithMachineActor(WithActorType(context.Background(), ActorTypeMachine), svc.ID)
		_, err := c.IssueLease(untyped, cfg.ID, 0, 0)
		require.Error(t, err)
		assert.Len(t, fake.Issued, before)
	})
}

// TestAgentRole_SecretsWriteRefused: an `agent` identity may not hold
// secrets.write (ADR-061 A1 §2 b, owner decision 2026-12-25), by grant and by role
// edit; an identity of another type is unaffected.
func TestAgentRole_SecretsWriteRefused(t *testing.T) {
	t.Parallel()
	w := newAgentWideningWorld(t)
	agent := w.machine("agent-1", MachineTypeAgent)
	svc := w.machine("svc-1", MachineTypeService)

	t.Run("grant of a secrets.write role to an agent is refused", func(t *testing.T) {
		role := w.customRole("writer", "secrets.read", "secrets.write")
		err := w.c.AssignMachineRole(w.ctx, agent.ID, role.ID, w.scope, 0, false)
		assert.ErrorIs(t, err, ErrAgentAdminRoleDenied)
		held, gerr := w.c.storage.GetMachineRoles(w.ctx, agent.ID)
		require.NoError(t, gerr)
		assert.Empty(t, held, "no grant is written")
		require.NoError(t, w.c.AssignMachineRole(w.ctx, svc.ID, role.ID, w.scope, 0, false), "a service identity may hold it")
	})

	t.Run("adding secrets.write to a role an agent holds is refused", func(t *testing.T) {
		role := w.customRole("reader", "secrets.read")
		w.grant(agent, role)
		err := w.c.AssignPermissionToRole(w.ctx, w.adminID, role.ID, w.perm("secrets.write"), false)
		assert.ErrorIs(t, err, ErrAgentRoleWideningDenied)
		assert.False(t, w.roleHas(role, "secrets.write"), "effect: the role was not widened")
		want := []uint{w.perm("secrets.read"), w.perm("secrets.write")}
		_, _, err = w.c.UpdateRole(w.ctx, w.adminID, &models.Role{ID: role.ID, Name: role.Name, Description: "d"}, &want)
		assert.ErrorIs(t, err, ErrAgentRoleWideningDenied)
		assert.False(t, w.roleHas(role, "secrets.write"))
	})

	t.Run("adding secrets.write to a role no agent holds is allowed", func(t *testing.T) {
		role := w.customRole("unheld", "secrets.read")
		require.NoError(t, w.c.AssignPermissionToRole(w.ctx, w.adminID, role.ID, w.perm("secrets.write"), false))
		assert.True(t, w.roleHas(role, "secrets.write"))
	})
}

func mkRoleWithPerms(t *testing.T, st storage.Storage, name string, all []*models.Permission, permNames ...string) *models.Role {
	t.Helper()
	ctx := context.Background()
	folded, err := identity.NewFoldedName(name)
	require.NoError(t, err)
	r, err := st.CreateRole(ctx, folded, name)
	require.NoError(t, err)
	for _, want := range permNames {
		found := false
		for _, p := range all {
			if p.Name == want {
				require.NoError(t, st.AssignPermissionToRole(ctx, r.ID, p.ID))
				found = true
			}
		}
		require.True(t, found, "permission %s not seeded", want)
	}
	return r
}

func mustRole(t *testing.T, st storage.Storage, name string) *models.Role {
	t.Helper()
	r, err := st.GetRoleByName(context.Background(), name)
	require.NoError(t, err)
	return r
}
