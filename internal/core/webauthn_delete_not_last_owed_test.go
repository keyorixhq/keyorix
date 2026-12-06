package core

// webauthn_delete_not_last_owed_test.go — AUTH-OUTAGE-DEC-1 item 2 (#5099): removing
// one of several passkeys is a revocation (WebAuthn stays on, one authenticator
// loses access), so the audit log never blocks it: the removal commits with a
// pending_audit_events record of its webauthn.credential_removed row, which is
// appended once the audit log is back. Removing the LAST passkey stays fail closed
// (TestWebAuthnLifecycleAudit_Delete_AuditOutageKeepsThePasskey), also when the
// direction read before the transaction said "not last".
//
// Red on main: every removal ran withAuditedMutation, so an audit outage refused
// the revocation of a passkey the user wanted gone.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestWebAuthnLifecycleAudit_DeleteNotLast_AuditOutageRemovesAndOwesTheRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newWebAuthnTestCore(t, true)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	seedCredential(t, c, db, 1, "cred-a")
	id := seededCredentialRowID(t, db)
	seedCredential(t, c, db, 1, "cred-b")
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	passkeyReauthGrant(t, c)
	err := refused(t, o, "webauthn.credential_removed", func() error {
		return c.DeleteWebAuthnCredential(ctx, 1, id, webauthnTestPassword)
	})
	require.NoError(t, err, "removing one of several passkeys is a revocation: never blocked by the audit log")
	enabled, creds := webauthnState(t, c, db)
	assert.True(t, enabled, "WebAuthn stays on: another passkey remains")
	assert.EqualValues(t, 1, creds, "the removed passkey must be gone")
	var gone int64
	require.NoError(t, db.Model(&models.WebAuthnCredential{}).Where("id = ?", id).Count(&gone).Error)
	assert.Zero(t, gone, "the passkey the user removed must be the one gone")
	assert.Empty(t, auditDescriptions(t, db, "webauthn.credential_removed"), "the refused row must not exist")
	var pending []models.PendingAuditEvent
	require.NoError(t, db.Where("event_type = ?", "webauthn.credential_removed").Find(&pending).Error)
	require.Len(t, pending, 1, "the refused row must be owed: a pending_audit_events record committed with the removal")
	assert.Contains(t, pending[0].Event, "1 remaining")
}

// The direction read before the transaction is advisory: when it says "not last"
// but the transaction finds the last passkey going (a concurrent removal), the
// removal is retried fail closed, so an audit outage keeps the last passkey.
func TestWebAuthnLifecycleAudit_DeleteLast_StaleNotLastReadStillFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newWebAuthnTestCore(t, true)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	seedCredential(t, c, db, 1, "cred-a")
	id := seededCredentialRowID(t, db)
	o := &auditOutage{}
	// The outer read (outside any transaction) reports a second passkey that the
	// transaction does not see; transaction handles are not hooked.
	c.storage = hooked(failAuditTxStorage(c.storage, o), &storeHooks{
		CountWebAuthnCredentials: func(next storage.Storage, ctx context.Context, userID uint) (int64, error) {
			n, err := next.CountWebAuthnCredentials(ctx, userID)
			return n + 1, err
		},
	})

	passkeyReauthGrant(t, c)
	err := refused(t, o, "webauthn.credential_removed", func() error {
		return c.DeleteWebAuthnCredential(ctx, 1, id, webauthnTestPassword)
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the last passkey's removal must stay fail closed")
	enabled, creds := webauthnState(t, c, db)
	assert.True(t, enabled, "WebAuthn must stay on")
	assert.EqualValues(t, 1, creds, "the last passkey must survive")
	var pending int64
	require.NoError(t, db.Model(&models.PendingAuditEvent{}).Count(&pending).Error)
	assert.Zero(t, pending, "a fail-closed removal owes nothing")
}
