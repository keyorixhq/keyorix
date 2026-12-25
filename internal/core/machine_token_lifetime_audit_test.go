package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// MACHTOKEN-DEFAULT-1: the token_issued and token_rotated audit rows name the
// lifetime the token was stored with (its expiry, or "never expires"), so an
// auditor can find the non-expiring credentials without joining the credential table.
// Runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
func TestIssueMachineToken_AuditRowNamesTheLifetime(t *testing.T) {
	t.Parallel()
	t.Run("sqlite", func(t *testing.T) {
		c, st := newBootstrappedCore(t)
		assertAuditRowNamesTheLifetime(t, c, st)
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
		assertAuditRowNamesTheLifetime(t, c, st)
	})
}

func assertAuditRowNamesTheLifetime(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
	ctx := context.Background()
	m, err := c.CreateMachineIdentity(ctx, 1, "lifetime-audit", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)

	exp := time.Date(2027, 3, 24, 10, 30, 0, 0, time.UTC)
	_, err = c.IssueMachineToken(ctx, 1, m.ID, 1, IssueMachineTokenParams{Name: "dated", ExpiresAt: &exp})
	require.NoError(t, err)
	never, err := c.IssueMachineToken(ctx, 1, m.ID, 1, IssueMachineTokenParams{Name: "never"})
	require.NoError(t, err)
	rotExp := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	_, err = c.IssueMachineToken(ctx, 1, m.ID, 1, IssueMachineTokenParams{Name: "rotated", ExpiresAt: &rotExp, ReplaceCredentialID: never.Credential.ID})
	require.NoError(t, err)

	descs := func(eventType string) []string {
		var rows []models.AuditEvent
		require.NoError(t, st.DB().Where("event_type = ?", eventType).Order("id").Find(&rows).Error)
		out := make([]string, 0, len(rows))
		for _, r := range rows {
			out = append(out, r.Description)
		}
		return out
	}
	issued := descs("machine_identity.token_issued")
	require.Len(t, issued, 2)
	assert.Contains(t, issued[0], "expires 2027-03-24T10:30:00Z")
	assert.Contains(t, issued[1], "never expires")
	rotated := descs("machine_identity.token_rotated")
	require.Len(t, rotated, 1)
	assert.Contains(t, rotated[0], "expires 2027-01-02T00:00:00Z")
}
