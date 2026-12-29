package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forEachBootstrappedBackend runs fn against a bootstrapped core on SQLite and,
// with KEYORIX_TEST_PG_DSN, on PostgreSQL (project 1, admin user 1).
func forEachBootstrappedBackend(t *testing.T, fn func(t *testing.T, c *KeyorixCore, st *store.LocalStorage)) {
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

// INFOSEC-MCP-AUDIT-1 (FABLE-INFOSEC-MCP-1 D-D): a bearer token of an `agent`
// identity expires within AgentMachineTokenMaxLifetimeDays. A token that never
// expires, or a longer one, is refused at issue and at rotation, and nothing is
// stored or revoked by the refused call. Other identity types are unaffected.
func TestAgentTokenLifetimeCeiling(t *testing.T) {
	t.Parallel()
	forEachBootstrappedBackend(t, assertAgentTokenLifetimeCeiling)
}

func assertAgentTokenLifetimeCeiling(t *testing.T, c *KeyorixCore, _ *store.LocalStorage) {
	ctx := context.Background()
	agent, err := c.CreateMachineIdentity(ctx, 1, "ceiling-agent", MachineTypeAgent, "", "", 0, 0)
	require.NoError(t, err)
	service, err := c.CreateMachineIdentity(ctx, 1, "ceiling-service", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)
	stored := func(machineID uint) int {
		creds, err := c.storage.ListMachineIdentityCredentials(ctx, machineID)
		require.NoError(t, err)
		return len(creds)
	}
	at := func(d time.Duration) *time.Time {
		v := c.now().UTC().Add(d)
		return &v
	}
	day := 24 * time.Hour

	// never_expires (nil) and a lifetime past the ceiling are refused, nothing stored.
	_, err = c.IssueMachineToken(ctx, 1, agent.ID, 1, IssueMachineTokenParams{Name: "never"})
	require.ErrorIs(t, err, ErrInvalidInput)
	assert.Contains(t, err.Error(), "never_expires is refused")
	_, err = c.IssueMachineToken(ctx, 1, agent.ID, 1, IssueMachineTokenParams{Name: "long", ExpiresAt: at(91 * day)})
	require.ErrorIs(t, err, ErrInvalidInput)
	assert.Contains(t, err.Error(), "within 90 days")
	assert.Equal(t, 0, stored(agent.ID), "a refused issue stores no credential")

	// The transport default (0 days -> 90) and anything shorter pass.
	def, err := MachineTokenExpiresAt(0, false, time.Now())
	require.NoError(t, err)
	ok, err := c.IssueMachineToken(ctx, 1, agent.ID, 1, IssueMachineTokenParams{Name: "default", ExpiresAt: def})
	require.NoError(t, err)
	_, err = c.IssueMachineToken(ctx, 1, agent.ID, 1, IssueMachineTokenParams{Name: "short", ExpiresAt: at(day)})
	require.NoError(t, err)

	// Rotation to a never-expiring token is refused before the old one is revoked.
	_, err = c.IssueMachineToken(ctx, 1, agent.ID, 1, IssueMachineTokenParams{Name: "rot-never", ReplaceCredentialID: ok.Credential.ID})
	require.ErrorIs(t, err, ErrInvalidInput)
	old, err := c.storage.GetMachineIdentityCredentialByID(ctx, ok.Credential.ID)
	require.NoError(t, err)
	assert.False(t, old.Revoked, "a refused rotation leaves the old credential in place")
	_, err = c.IssueMachineToken(ctx, 1, agent.ID, 1, IssueMachineTokenParams{Name: "rot-ok", ExpiresAt: at(30 * day), ReplaceCredentialID: ok.Credential.ID})
	require.NoError(t, err)

	// A service identity may still hold a token that never expires.
	_, err = c.IssueMachineToken(ctx, 1, service.ID, 1, IssueMachineTokenParams{Name: "svc-never"})
	require.NoError(t, err)
}
