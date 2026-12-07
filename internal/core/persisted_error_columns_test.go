// persisted_error_columns_test.go — the columns an admin reads in the UI and API
// (RotationPolicy.LastRotationError, DynamicSecretLease.RevokeError) never carry the text of an
// upstream or driver error: it can quote a DSN, a credential or attacker-controlled bytes
// (KFZ-2026-206 class). The row says what failed in fixed words; the log has the cause.
// Invariant: INV-CORE-audit-description-no-external-error-text. Guard for the class:
// TestAuditDescriptions_DoNotFormatErrorText (persisted-column sinks).
package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// columnCanary stands for a credential, DSN fragment or hostile bytes in upstream error text.
const columnCanary = "CANARY-upstream-s3cr3t-9f2e"

// partialRotationExecutor mints a value, then reports a prior credential it could not remove,
// the way the cloud key backends do (ports.RotationPartialError).
type partialRotationExecutor struct{ name string }

func (p *partialRotationExecutor) Name() string                                 { return p.name }
func (p *partialRotationExecutor) Type() string                                 { return "fake" }
func (p *partialRotationExecutor) Rotate(context.Context, string, string) error { return nil }
func (p *partialRotationExecutor) GenerateUpstream(context.Context, string) (string, error) {
	return "minted-value", &ports.RotationPartialError{
		Value:    "minted-value",
		Err:      errors.New("DeleteAccessKey: AccessDenied for " + columnCanary),
		Leftover: []string{"AKIAOLDKEY0001"},
	}
}

func TestLastRotationError_BackendFailureCarriesNoUpstreamText(t *testing.T) {
	fake := &fakeExecutor{name: "pg", err: errors.New("dial tcp: postgres://svc:" + columnCanary + "@db.internal/app: connection refused")}
	c, db, fixed := backendPolicyCore(t, fake)
	seedBackendSecret(t, db, 1, "pg", "app_svc", fixed.Add(-60*24*time.Hour))

	_, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)

	info, err := c.GetRotationState(context.Background(), 1)
	require.NoError(t, err)
	assert.Equal(t, RotationStateFailed, info.State)
	assert.NotContains(t, info.LastRotationError, columnCanary)
	assert.NotContains(t, info.LastRotationError, "connection refused")
	assert.Contains(t, info.LastRotationError, `via backend "pg" ref "app_svc"`, "the row still names the backend and ref")
	assert.Contains(t, info.LastRotationError, "server log")
}

func TestLastRotationError_PartialRotationNamesLeftoverNotUpstreamText(t *testing.T) {
	c, db, fixed := rotationExecCore(t)
	pid := uint(1)
	require.NoError(t, db.Create(&models.RotationPolicy{
		ID: 1, Name: "30-day", Scope: "project", ProjectID: &pid, IntervalDays: 30, IsActive: true, CreatedBy: "admin",
	}).Error)
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{&partialRotationExecutor{name: "aws"}}))
	seedBackendSecret(t, db, 1, "aws", "svc-user", fixed.Add(-60*24*time.Hour))

	_, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)

	info, err := c.GetRotationState(context.Background(), 1)
	require.NoError(t, err)
	assert.Equal(t, RotationStateFailed, info.State)
	assert.NotContains(t, info.LastRotationError, columnCanary)
	assert.NotContains(t, info.LastRotationError, "AccessDenied")
	assert.Contains(t, info.LastRotationError, "AKIAOLDKEY0001", "the leftover key id is what the operator must remove")
}

// revokeRefusingEngine fails Revoke with an error that carries the canary.
type revokeRefusingEngine struct {
	*dynamictest.FakeEngine
	err error
}

func (e *revokeRefusingEngine) Revoke(context.Context, string, string) error { return e.err }

func TestRevokeError_ForbiddenOptionColumnNamesOptionNotReason(t *testing.T) {
	t.Parallel()
	c, _, fake, _ := newDynamicTestCore(t)
	ctx := context.Background()
	cfg := mkConfig(t, c, ctx)
	issued, err := c.IssueLease(ctx, cfg.ID, 0, 7)
	require.NoError(t, err)

	refuse := &revokeRefusingEngine{FakeEngine: fake, err: &dsn.ForbiddenOptionError{Backend: "postgres", Option: "service", Reason: "operator guidance with " + columnCanary}}
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return refuse, nil })
	require.Error(t, c.RevokeLease(ctx, issued.LeaseID, 7, "manual"))

	l, err := c.storage.GetDynamicSecretLease(ctx, issued.LeaseID)
	require.NoError(t, err)
	assert.Equal(t, "revoke_failed", l.Status)
	assert.NotContains(t, l.RevokeError, columnCanary, "fe's reason text is not stored")
	assert.Contains(t, l.RevokeError, `"service"`, "the option name is")
	assert.Contains(t, l.RevokeError, "drop the lease's role by hand")
}

func TestRevokeError_OrphanedRoleColumnCarriesNoDriverText(t *testing.T) {
	t.Parallel()
	c, _, fake, _ := newDynamicTestCore(t)
	ctx := context.Background()
	cfg := mkConfig(t, c, ctx)

	refuse := &revokeRefusingEngine{FakeEngine: fake, err: errors.New("drop role: postgres://admin:" + columnCanary + "@db.internal: refused")}
	c.cleanupOrphanedRole(ctx, cfg, refuse, adminDSNPlain, "kx_orphan_canary", 7)

	leases, err := c.ListDynamicSecretLeases(ctx, cfg.ID)
	require.NoError(t, err)
	require.Len(t, leases, 1)
	assert.Equal(t, "revoke_failed", leases[0].Status)
	assert.NotContains(t, leases[0].RevokeError, columnCanary)
	assert.NotContains(t, leases[0].RevokeError, "db.internal")
	assert.Contains(t, leases[0].RevokeError, "orphaned on aborted issue")
}
