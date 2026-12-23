package core

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
)

// unconfirmedEngine answers Revoke with ErrRevokeUnconfirmed until confirmed is set.
type unconfirmedEngine struct {
	*dynamictest.FakeEngine
	confirmed bool
}

func (u *unconfirmedEngine) Revoke(ctx context.Context, dsn, role string) error {
	if !u.confirmed {
		return fmt.Errorf("delete Secret answered HTTP 404 that could not be confirmed: %w", dynamic.ErrRevokeUnconfirmed)
	}
	return u.FakeEngine.Revoke(ctx, dsn, role)
}

// Issue #5597: a revoke whose "not found" answer could not be confirmed must leave the lease
// unrevoked (no RevokedAt), tell the operator it is unconfirmed (distinct from a plain
// backend failure), audit it as failed, and stay retryable until a confirmed answer.
// It does not verify the sweep scheduler itself (the sweep query includes revoke_failed
// leases, guarded elsewhere).
func TestDynamicSecrets_RevokeUnconfirmedIsNotRevokedAndRetryable(t *testing.T) {
	c, db, fake, _ := newDynamicTestCore(t)
	ue := &unconfirmedEngine{FakeEngine: fake}
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return ue, nil })
	ctx := context.Background()
	cfg := mkConfig(t, c, ctx)
	issued, err := c.IssueLease(ctx, cfg.ID, 0, 7)
	require.NoError(t, err)

	require.Error(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"))
	l, err := c.storage.GetDynamicSecretLease(ctx, issued.LeaseID)
	require.NoError(t, err)
	assert.Equal(t, "revoke_failed", l.Status, "an unconfirmed revoke is not a revoked lease")
	assert.Nil(t, l.RevokedAt)
	assert.Contains(t, l.RevokeError, "unconfirmed", "the operator can tell this from a plain backend failure")
	assert.Empty(t, auditDescriptions(t, db, "dynamic_lease.revoked"))
	failed := auditDescriptions(t, db, "dynamic_lease.revoke_failed")
	require.Len(t, failed, 1)
	assert.Contains(t, failed[0], "unconfirmed")

	ue.confirmed = true
	require.NoError(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"), "the retry with a confirmed answer revokes")
	l, err = c.storage.GetDynamicSecretLease(ctx, issued.LeaseID)
	require.NoError(t, err)
	assert.Equal(t, "revoked", l.Status)
	assert.Empty(t, l.RevokeError)
}
