package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// failingRevokeEngine fails every Revoke until ok is set.
type failingRevokeEngine struct {
	*dynamictest.FakeEngine
	ok bool
}

func (f *failingRevokeEngine) Revoke(ctx context.Context, dsn, role string) error {
	if !f.ok {
		return errors.New("target unreachable")
	}
	return f.FakeEngine.Revoke(ctx, dsn, role)
}

// leaseRow reads the stored row straight from the table, credential columns included.
func leaseRow(t *testing.T, db *gorm.DB, leaseID string) models.DynamicSecretLease {
	t.Helper()
	var l models.DynamicSecretLease
	require.NoError(t, db.Where("lease_id = ?", leaseID).First(&l).Error)
	return l
}

// TestDynamicSecrets_RevokeLease_ClearsStoredCredential (F6, FABLE-INFOSEC-DATA-1):
// once a lease is revoked its encrypted issued credential is gone from the row, so
// it no longer sits in every backup and key sweep for a credential that is dead.
// The lease status, revoked_at and the dynamic_lease.revoked audit row are as before.
// A revoke_failed lease drops it as well (PURGE-LIFECYCLE-2 item 3): the retry
// that succeeds works from the role name, not from the stored credential.
func TestDynamicSecrets_RevokeLease_ClearsStoredCredential(t *testing.T) {
	t.Run("revoked", func(t *testing.T) {
		c, db, _, _ := newDynamicTestCore(t)
		ctx := context.Background()
		cfg := mkConfig(t, c, ctx)
		issued, err := c.IssueLease(ctx, cfg.ID, 0, 7)
		require.NoError(t, err)
		require.NotEmpty(t, leaseRow(t, db, issued.LeaseID).CredentialEnc, "precondition: the issued credential is stored")

		require.NoError(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"))

		l := leaseRow(t, db, issued.LeaseID)
		assert.Empty(t, l.CredentialEnc, "a revoked lease must not keep its credential")
		assert.Empty(t, l.CredentialMeta)
		assert.Equal(t, "revoked", l.Status)
		assert.Equal(t, "manual", l.RevokeReason)
		assert.NotNil(t, l.RevokedAt)
		assert.NotEmpty(t, l.RoleName, "the role name stays: it is what an operator drops by hand")
		assert.Len(t, auditDescriptions(t, db, "dynamic_lease.revoked"), 1)
	})

	t.Run("revoke_failed_then_retried", func(t *testing.T) {
		c, db, fake, _ := newDynamicTestCore(t)
		fe := &failingRevokeEngine{FakeEngine: fake}
		c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fe, nil })
		ctx := context.Background()
		cfg := mkConfig(t, c, ctx)
		issued, err := c.IssueLease(ctx, cfg.ID, 0, 7)
		require.NoError(t, err)

		require.Error(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"))
		l := leaseRow(t, db, issued.LeaseID)
		assert.Equal(t, "revoke_failed", l.Status)
		assert.Empty(t, l.CredentialEnc, "a revoke_failed lease must not keep the credential either")
		assert.Empty(t, l.CredentialMeta)
		assert.Len(t, auditDescriptions(t, db, "dynamic_lease.revoke_failed"), 1)

		fe.ok = true
		require.NoError(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"))
		l = leaseRow(t, db, issued.LeaseID)
		assert.Equal(t, "revoked", l.Status)
		assert.Empty(t, l.CredentialEnc, "the successful retry still works from the role name")
		assert.Empty(t, l.CredentialMeta)
		assert.Len(t, auditDescriptions(t, db, "dynamic_lease.revoked"), 1)
	})
}
