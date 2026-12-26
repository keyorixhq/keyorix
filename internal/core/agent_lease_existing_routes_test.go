package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAgentLease_ExistingRoutesKeepAgentRules drives only the lease methods that
// existed before ADR-061 A1 PR 5 (IssueLease, RenewLease, RevokeLease,
// RevokeLeasesForConfig) as an agent identity that also holds project_admin,
// so the route gates of the existing lease routes (secrets.write) pass. On
// those paths the agent still gets at most 3600 s, cannot renew, and cannot
// revoke a lease it did not issue. Self-contained (no PR 5 helper) so it runs
// against the pre-PR tree as the red half of the proof; the by-reference route
// and revoke-own are in agent_lease_test.go.
func TestAgentLease_ExistingRoutesKeepAgentRules(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	now := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.SetAuthEncryptor(enc)
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
	proj, err := st.CreateProject(ctx, &models.Project{Name: "agent-lease-existing"})
	require.NoError(t, err)
	env, err := st.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: proj.ID})
	require.NoError(t, err)
	cfg, err := c.CreateDynamicSecretConfig(ctx, &CreateDynamicSecretConfigRequest{
		Name: "pg-ro", ProjectID: proj.ID, EnvironmentID: env.ID, BackendType: "postgres",
		AdminDSN: adminDSNPlain, CreationTemplate: "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
		DefaultTTLSeconds: 3600, MaxTTLSeconds: 7200, CreatedBy: "admin", ActorID: admin.ID,
	})
	require.NoError(t, err)
	agent, err := c.CreateMachineIdentity(ctx, proj.ID, "agent-admin", MachineTypeAgent, "", "", 0, 0)
	require.NoError(t, err)
	for _, roleName := range []string{"project_agent", "project_admin"} {
		r, err := st.GetRoleByName(ctx, roleName)
		require.NoError(t, err, roleName)
		// Straight to storage, the shape of a grant written before the agent
		// role-widening refusal.
		require.NoError(t, st.AssignMachineRole(ctx, agent.ID, r.ID, storage.Scope{ProjectID: proj.ID}), roleName)
	}
	agentCtx := machineCtx(agent)

	humanLease, err := c.IssueLease(ctx, cfg.ID, 0, admin.ID)
	require.NoError(t, err)

	own, err := c.IssueLease(agentCtx, cfg.ID, 7200, 0)
	require.NoError(t, err)
	assert.Equal(t, now.Add(3600*time.Second), own.ExpiresAt, "an agent's 7200 s request is lowered to 3600 s")

	_, err = c.RenewLease(agentCtx, own.LeaseID, 900, 0)
	assert.ErrorIs(t, err, ErrPermissionDenied, "an agent cannot renew")

	err = c.RevokeLease(agentCtx, humanLease.LeaseID, 0, "manual")
	assert.ErrorIs(t, err, ErrPermissionDenied, "an agent cannot revoke another identity's lease")
	_, _, err = c.RevokeLeasesForConfig(agentCtx, cfg.ID, 0, "bulk")
	assert.ErrorIs(t, err, ErrPermissionDenied, "an agent cannot run revoke-all")

	got, err := st.GetDynamicSecretLease(ctx, humanLease.LeaseID)
	require.NoError(t, err)
	assert.Equal(t, "active", got.Status, "effect, not just the return value: the human's lease is still live")
	assert.NotContains(t, fake.Revoked, humanLease.Username)

	require.NoError(t, c.RevokeLease(agentCtx, own.LeaseID, 0, "manual"), "its own lease it may revoke")

	// The project-deletion cascade revokes on the server's own account: the
	// agent rule must not leave the project's other leases live.
	require.NoError(t, c.DeleteProject(agentCtx, 0, proj.ID, true))
	assert.Contains(t, fake.Revoked, humanLease.Username, "project deletion revokes every lease, whoever deleted it")
}
