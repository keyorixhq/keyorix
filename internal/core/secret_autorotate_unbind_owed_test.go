package core

// secret_autorotate_unbind_owed_test.go — AUDIT-503-TAILS-NOV-1 item 3: the owed
// path of SetSecretAutoRotate (#4718). Clearing an existing rotation-backend binding
// is a revocation of a grant: the audit log being down never blocks it, and its
// secret.auto_rotate_config row is owed (queued in pending_audit_events, written by
// the backfill once the log is back). Every other change of the spec (enable, change
// the spec, bind or rebind a backend) fails closed: it commits with its row or not
// at all. The backend is the package's fakeExecutor (no network).

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSetSecretAutoRotate_UnbindingBackendIsOwedWhileAuditIsDown(t *testing.T) {
	c, db, fixed := rotationExecCore(t)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{&fakeExecutor{name: "pg"}}))
	seedBackendSecret(t, db, 1, "pg", "app_svc", fixed.Add(-24*time.Hour))
	ctx := context.Background()
	// actor 9 holds admin authority on the project: the unbind and the rebind below
	// are refused (or not) by the audit log, never by the admin-authority ceiling.
	require.NoError(t, db.Create(&models.Role{ID: 1, Name: "project_admin", BypassesPermissionChecks: true}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 9, RoleID: 1, ProjectID: 1}).Error)

	down := &atomic.Bool{}
	c.storage = (&auditOutageStorage{inner: c.storage, down: down}).store()

	count := func(model any) (n int64) {
		t.Helper()
		require.NoError(t, db.Model(model).Count(&n).Error)
		return n
	}
	configRows := func() (n int64) {
		t.Helper()
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", EventSecretAutoRotateConfig).Count(&n).Error)
		return n
	}
	secret := func() models.SecretNode {
		t.Helper()
		var s models.SecretNode
		require.NoError(t, db.First(&s, 1).Error)
		return s
	}

	down.Store(true)

	// Control: rebinding to another ref is a grant, so it fails closed and leaves
	// the binding as it was.
	pending, rows := count(&models.PendingAuditEvent{}), configRows()
	err := c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: true, Backend: "pg", Ref: "other_svc"}, 9)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a rebind must fail closed while the audit log is down")
	require.Equal(t, "app_svc", secret().RotationRef, "a refused rebind changed the binding")
	require.Equal(t, pending, count(&models.PendingAuditEvent{}), "a refused grant owes nothing: it did not happen")
	require.Equal(t, rows, configRows())

	// The unbind goes through, and its row is owed.
	require.NoError(t, c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: true}, 9),
		"unbinding a backend was blocked by the audit log")
	s := secret()
	require.Empty(t, s.RotationBackend, "binding cleared")
	require.Empty(t, s.RotationRef, "ref cleared")
	require.Equal(t, pending+1, count(&models.PendingAuditEvent{}), "the unbind's row is owed: queued while the log is down")
	require.Equal(t, rows, configRows(), "nothing reached the audit log while it was down")

	// Control: with the binding gone, enabling again is a plain grant again.
	err = c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: true, Length: 40}, 9)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a change of the spec must fail closed while the audit log is down")
	require.Equal(t, 0, secret().RotationLength, "a refused change of the spec was applied")

	// The log is back: the backfill writes exactly the owed row.
	down.Store(false)
	written, err := c.BackfillPendingAuditEvents(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, written)
	require.Equal(t, int64(0), count(&models.PendingAuditEvent{}), "nothing left owed")
	require.Equal(t, rows+1, configRows(), "the owed row is in the audit log")
}
