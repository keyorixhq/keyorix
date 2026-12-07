//go:build !windows

// errtext_rows_test.go — the audit rows the `keyorix-server admin` commands write carry no
// error text: a storage or driver error can quote a DSN, a row value or input, and an audit row
// is read by auditors and forwarded to SIEMs (KFZ-2026-206 class,
// INV-CORE-audit-description-no-external-error-text). The cause reaches the operator's console
// (the returned error or stderr). Guard for the class:
// TestAuditDescriptions_DoNotFormatErrorText/admin (internal/core).
package admin

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

// rowCanary stands for a credential or DSN fragment a driver error can quote.
const rowCanary = "CANARY-admin-s3cr3t-4d1e"

// verifyFaultStore fails VerifyAuditChain with an error that carries the canary.
type verifyFaultStore struct{ *storelib.LocalStorage }

func (verifyFaultStore) VerifyAuditChain(context.Context, *corestorage.AuditChainAnchor) (*corestorage.AuditChainVerification, error) {
	return nil, errors.New("pq: could not read audit_events: dial postgres://keyorix:" + rowCanary + "@db.internal")
}

func TestRunAuditedAdminAction_FailedRowCarriesNoActionError(t *testing.T) {
	cfg, dbPath := auditedActionTarget(t)
	boom := errors.New("apply failed: postgres://keyorix:" + rowCanary + "@db.internal/keyorix")
	_, err := captureStdout(t, func() error {
		return runAuditedAdminAction(cfg, "admin.test_action", "test action", func() error { return boom })
	})
	require.ErrorIs(t, err, boom, "the operator still gets the cause")
	assert.Contains(t, err.Error(), rowCanary)

	withProbeDB(t, dbPath, func(db *gorm.DB) {
		var ev models.AuditEvent
		require.NoError(t, db.Where("event_type = ?", "admin.test_action_failed").First(&ev).Error)
		assert.NotContains(t, ev.Description, rowCanary)
		assert.NotContains(t, ev.Description, "apply failed")
		assert.Contains(t, ev.Description, "FAILED")
	})
}

func TestLockBypassNote_NamesTheKindNotTheError(t *testing.T) {
	cause := errors.New("pq: password authentication failed: postgres://keyorix:" + rowCanary + "@db.internal")
	oldBypass, oldKind := lockBypass, lockBypassKind
	t.Cleanup(func() { lockBypass, lockBypassKind = oldBypass, oldKind })
	lockBypass, lockBypassKind = cause.Error(), lockBypassReason(serverguard.IsLockHeld(cause))

	note := withLockBypassNote("keyorix-server admin migrate")
	assert.Contains(t, note, "WITHOUT the exclusive database lock", "the bypass is still recorded")
	assert.Contains(t, note, "could not be acquired")
	assert.NotContains(t, note, rowCanary)
	assert.NotContains(t, note, "password authentication")
	assert.Contains(t, lockBypass, rowCanary, "the console and refusal messages keep the cause")

	// A caller that set lockBypass without the kind still gets fixed wording.
	lockBypassKind = ""
	assert.NotContains(t, withLockBypassNote("x"), rowCanary)
}

func TestPerformRecoverAdmin_ChainVerifyErrorIsNotQuotedInTheRow(t *testing.T) {
	ctx := context.Background()
	store := newRecoverAdminTestStore(t)
	user := seedAdminUser(t, ctx, store, "admin9", "admin9@example.com", "OldPassw0rd!")
	rawKey := seedRecoveryKey(t, ctx, store)

	_, err := performRecoverAdmin(ctx, verifyFaultStore{store}, fmt.Sprintf("%d", user.ID), rawKey, false)
	require.NoError(t, err, "an unverifiable chain does not block the recovery")

	action := "admin.recover_admin"
	events, _, err := store.GetAuditLogs(ctx, &corestorage.AuditFilter{Action: &action, PageSize: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.NotContains(t, events[0].Description, rowCanary)
	assert.NotContains(t, events[0].Description, "audit_events")
	assert.Contains(t, events[0].Description, "could not verify audit chain integrity")
}

func TestPerformResetMFA_ChainVerifyErrorIsNotQuotedInTheRow(t *testing.T) {
	ctx := context.Background()
	store := newResetMFATestStore(t)
	key := seedRecoveryKey(t, ctx, store)
	seedEnrolledUser(t, ctx, store, "alice")

	_, err := performResetMFA(ctx, verifyFaultStore{store}, "alice", key, false, time.Hour)
	require.NoError(t, err, "an unverifiable chain does not block the reset")

	evs := auditEventsOfType(t, ctx, store, eventAdminResetMFA)
	require.Len(t, evs, 1)
	assert.NotContains(t, evs[0].Description, rowCanary)
	assert.NotContains(t, evs[0].Description, "audit_events")
	assert.Contains(t, evs[0].Description, "could not be verified before this event")
}
