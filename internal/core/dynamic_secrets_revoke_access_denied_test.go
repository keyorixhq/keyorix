package core

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
)

// accessDeniedEngine answers Revoke the way the PostgreSQL engine does when the admin role
// may not drop the role (#6124).
type accessDeniedEngine struct{ *dynamictest.FakeEngine }

func (accessDeniedEngine) Revoke(context.Context, string, string) error {
	return fmt.Errorf("revoke role kx_dyn_x: drop owned: permission denied: %w", dsn.ErrRevokeAccessDenied)
}

// Issue #6124: a revoke the target refuses for lack of privilege leaves the lease
// revoke_failed (credential possibly live), and the reason on the lease and in the audit
// row names the cause and the fix instead of the generic "backend revoke failed". The
// reason is fixed wording: the driver text stays in the server log.
func TestDynamicSecrets_RevokeAccessDeniedNamesTheCause(t *testing.T) {
	c, db, fake, _ := newDynamicTestCore(t)
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return accessDeniedEngine{fake}, nil })
	ctx := context.Background()
	cfg := mkConfig(t, c, ctx)
	issued, err := c.IssueLease(ctx, cfg.ID, 0, 7)
	require.NoError(t, err)

	require.Error(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"))
	l, err := c.storage.GetDynamicSecretLease(ctx, issued.LeaseID)
	require.NoError(t, err)
	assert.Equal(t, "revoke_failed", l.Status)
	assert.Nil(t, l.RevokedAt)
	assert.Contains(t, l.RevokeError, "lacks the privilege")
	assert.Contains(t, l.RevokeError, "INHERIT and SET")
	assert.NotContains(t, l.RevokeError, "kx_dyn_x", "no driver text in the stored reason")
	failed := auditDescriptions(t, db, "dynamic_lease.revoke_failed")
	require.Len(t, failed, 1)
	assert.Contains(t, failed[0], "lacks the privilege")
}
