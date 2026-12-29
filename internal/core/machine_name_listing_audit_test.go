package core

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// INFOSEC-MCP-AUDIT-1 (FABLE-INFOSEC-MCP-1 D-C): every name-listing call by a
// machine identity writes exactly one machine_identity.names_listed row naming
// the identity, the scope, the number of names returned and the client claim,
// and carrying no name. A user's listing writes none. On main no row existed.
func TestMachineNameListingAudit(t *testing.T) {
	t.Parallel()
	forEachListingAuditBackend(t, assertMachineNameListingAudit)
}

const listingAuditSecretName = "listing-audit-sentinel-db-password"

func assertMachineNameListingAudit(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
	ctx := context.Background()
	w := newAgentLeaseWorld(t, c, st)
	for _, name := range []string{listingAuditSecretName, "listing-audit-sentinel-api-key"} {
		_, err := st.CreateSecret(ctx, &models.SecretNode{
			Name: name, ProjectID: w.project.ID, EnvironmentID: w.env.ID, Type: "password", OwnerID: w.adminID,
			IsSecret: true, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		})
		require.NoError(t, err)
	}
	agent := w.machine(t, "listing-agent", MachineTypeAgent, "project_agent")
	mctx := WithKeyorixClient(machineCtx(agent), "keyorix-mcp/test")

	rows := func() []models.AuditEvent {
		var got []models.AuditEvent
		require.NoError(t, st.DB().Where("event_type = ?", "machine_identity.names_listed").Order("id").Find(&got).Error)
		return got
	}
	// Decoded generically and matched on literals, so the test compiles on a tree
	// without the row (the red proof) and pins the wire names.
	detail := func(e models.AuditEvent) map[string]any {
		var d map[string]any
		require.NoError(t, json.Unmarshal([]byte(e.Diff), &d), e.Diff)
		return d
	}
	noNames := func(e models.AuditEvent) {
		for _, s := range []string{e.Description, e.Diff} {
			assert.NotContains(t, s, "listing-audit-sentinel", "the row carries no secret name")
			assert.NotContains(t, s, "pg-ro", "the row carries no dynamic config name")
		}
	}

	// A user's listing (no machine actor) writes no row.
	_, err := c.ListSecretsInScope(ctx, &models.SecretListFilter{ProjectID: &w.project.ID})
	require.NoError(t, err)
	require.Empty(t, rows(), "a user's listing is not a machine listing")

	// REST/gRPC secret listing by the machine: one row per call.
	resp, err := c.ListSecretsInScope(mctx, &models.SecretListFilter{ProjectID: &w.project.ID, EnvironmentID: &w.env.ID})
	require.NoError(t, err)
	require.Len(t, resp.Secrets, 2)
	got := rows()
	require.Len(t, got, 1, "one listing call, one row")
	e := got[0]
	require.NotNil(t, e.MachineIdentityID)
	assert.Equal(t, agent.ID, *e.MachineIdentityID)
	assert.Equal(t, ActorTypeMachine, e.ActorType)
	assert.Nil(t, e.UserID)
	require.NotNil(t, e.ProjectID)
	assert.Equal(t, w.project.ID, *e.ProjectID)
	assert.Equal(t, map[string]any{
		"action": "list_secrets", "identity_type": MachineTypeAgent, "project_id": float64(w.project.ID),
		"environment_id": float64(w.env.ID), "names_returned": float64(2), "truncated": false, "client": "keyorix-mcp/test",
	}, detail(e))
	noNames(e)

	// An empty result is still a listing call.
	other := uint(999999)
	_, err = c.ListSecretsInScope(mctx, &models.SecretListFilter{ProjectID: &w.project.ID, EnvironmentID: &other})
	require.NoError(t, err)
	got = rows()
	require.Len(t, got, 2)
	assert.Equal(t, float64(0), detail(got[1])["names_returned"])

	// The agent's access view: one row counting secrets and dynamic configs.
	view, err := c.AgentAccess(mctx)
	require.NoError(t, err)
	got = rows()
	require.Len(t, got, 3)
	e = got[2]
	d := detail(e)
	assert.Equal(t, "agent_access", d["action"])
	assert.Equal(t, float64(len(view.Secrets)+len(view.DynamicConfigs)), d["names_returned"])
	assert.Positive(t, d["names_returned"])
	assert.Positive(t, d["scopes"])
	assert.Equal(t, "keyorix-mcp/test", d["client"])
	require.NotNil(t, e.MachineIdentityID)
	assert.Equal(t, agent.ID, *e.MachineIdentityID)
	noNames(e)

	// Dynamic-secret config names (REST GET /api/v1/dynamic-secrets/configs, gRPC
	// ListConfigs): a user's listing writes no row, the machine's writes one.
	_, err = c.ListDynamicSecretConfigs(ctx, w.project.ID, w.env.ID)
	require.NoError(t, err)
	require.Len(t, rows(), 3, "a user's config listing is not a machine listing")
	cfgs, err := c.ListDynamicSecretConfigs(mctx, w.project.ID, w.env.ID)
	require.NoError(t, err)
	require.NotEmpty(t, cfgs)
	got = rows()
	require.Len(t, got, 4, "one config listing call, one row")
	e = got[3]
	require.NotNil(t, e.MachineIdentityID)
	assert.Equal(t, agent.ID, *e.MachineIdentityID)
	assert.Nil(t, e.UserID)
	assert.Equal(t, map[string]any{
		"action": "list_dynamic_configs", "identity_type": MachineTypeAgent, "project_id": float64(w.project.ID),
		"environment_id": float64(w.env.ID), "names_returned": float64(len(cfgs)), "truncated": false, "client": "keyorix-mcp/test",
	}, detail(e))
	noNames(e)

	// Drifted secret key names (REST GET /api/v1/projects/{id}/drift). A second
	// environment without the sentinels makes both of them drift.
	_, err = st.CreateEnvironment(ctx, &models.Environment{Name: "listing-audit-staging", ProjectID: w.project.ID})
	require.NoError(t, err)
	_, err = c.DetectProjectDrift(ctx, w.project.ID)
	require.NoError(t, err)
	require.Len(t, rows(), 4, "a user's drift report is not a machine listing")
	drift, err := c.DetectProjectDrift(mctx, w.project.ID)
	require.NoError(t, err)
	require.NotEmpty(t, drift.DriftedKeys)
	got = rows()
	require.Len(t, got, 5, "one drift call, one row")
	e = got[4]
	require.NotNil(t, e.MachineIdentityID)
	assert.Equal(t, agent.ID, *e.MachineIdentityID)
	require.NotNil(t, e.ProjectID)
	assert.Equal(t, w.project.ID, *e.ProjectID)
	assert.Equal(t, map[string]any{
		"action": "project_drift", "identity_type": MachineTypeAgent, "project_id": float64(w.project.ID),
		"names_returned": float64(len(drift.DriftedKeys)), "truncated": false, "client": "keyorix-mcp/test",
	}, detail(e))
	noNames(e)
}

// forEachListingAuditBackend runs fn against a bootstrapped core on SQLite and,
// with KEYORIX_TEST_PG_DSN, on PostgreSQL (project 1, admin user 1).
func forEachListingAuditBackend(t *testing.T, fn func(t *testing.T, c *KeyorixCore, st *store.LocalStorage)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		c, st := newBootstrappedCore(t)
		fn(t, c, st)
	})
	t.Run("postgres", func(t *testing.T) {
		st := store.NewLocalStorage(pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t))))
		c := NewKeyorixCore(st)
		c.SetBootstrapToken("test-bootstrap-token")
		_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
			Username: "admin", Email: "admin@example.com", Password: "BootstrapPass123!", DisplayName: "Admin",
			Token: "test-bootstrap-token",
		})
		require.NoError(t, err)
		fn(t, c, st)
	})
}
