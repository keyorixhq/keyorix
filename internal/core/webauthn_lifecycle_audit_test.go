package core

// webauthn_lifecycle_audit_test.go — #4718, the WebAuthn credential lifecycle rows.
// Registering and removing a passkey commit with their audit row
// (withAuditedMutation); disabling a passkey suspected cloned is a protective
// revocation, so it takes effect even when the audit log refuses its row, which
// is owed (a pending_audit_events record committed with the disable).
//
// Red on main: each committed first and wrote its row after the commit through
// c.storage with the result discarded. Under an audit outage the registration and
// the removal stood and reported success, and the clone disable left no record of
// its row at all. The outage is failAuditTxStorage
// (secret_mutation_audit_untagged_test.go), which refuses one event type on every
// handle, transaction-scoped ones included.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestWebAuthnLifecycleAudit_Register_AuditOutageAddsNoPasskey(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	var cred *models.WebAuthnCredential
	err := refused(t, o, "webauthn.registered", func() error {
		var err error
		cred, err = specRegister(t, c)
		return err
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a registration whose row was refused must not report success")
	assert.Nil(t, cred)
	enabled, creds := webauthnState(t, c, db)
	assert.False(t, enabled, "WebAuthn must stay off")
	assert.Zero(t, creds, "no passkey may be stored without its row")

	_, err = specRegister(t, c)
	require.NoError(t, err, "the registration goes through once the audit log is back")
	enabled, creds = webauthnState(t, c, db)
	assert.True(t, enabled)
	assert.EqualValues(t, 1, creds)
	assert.Len(t, auditDescriptions(t, db, "webauthn.registered"), 1)
}

func TestWebAuthnLifecycleAudit_Delete_AuditOutageKeepsThePasskey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newWebAuthnTestCore(t, true)
	seedCredential(t, c, db, 1, "cred-a")
	id := seededCredentialRowID(t, db)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	passkeyReauthGrant(t, c)
	err := refused(t, o, "webauthn.credential_removed", func() error {
		return c.DeleteWebAuthnCredential(ctx, 1, id, webauthnTestPassword)
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a removal whose row was refused must not report success")
	enabled, creds := webauthnState(t, c, db)
	assert.True(t, enabled, "WebAuthn must stay on")
	assert.EqualValues(t, 1, creds, "the passkey must survive")

	passkeyReauthGrant(t, c) // the refused attempt consumed the first one
	require.NoError(t, c.DeleteWebAuthnCredential(ctx, 1, id, webauthnTestPassword))
	enabled, creds = webauthnState(t, c, db)
	assert.False(t, enabled)
	assert.Zero(t, creds)
	assert.Len(t, auditDescriptions(t, db, "webauthn.credential_removed"), 1)
}

// The clone disable must never be skipped or rolled back because the audit log
// refused its row: the passkey is disabled, and the row is owed.
func TestWebAuthnLifecycleAudit_CloneDisable_AuditOutageStillDisablesAndOwesTheRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newWebAuthnTestCore(t, true)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	seedCredential(t, c, db, 1, "cred-cloned")
	var row models.WebAuthnCredential
	require.NoError(t, db.Where("user_id = ?", 1).First(&row).Error)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	err := refused(t, o, EventWebAuthnCloneDetected, func() error {
		return c.markWebAuthnCredentialClonedDisabled(ctx, &row, "198.51.100.7")
	})
	require.NoError(t, err, "a protective disable is never blocked by the audit log")
	var stored models.WebAuthnCredential
	require.NoError(t, db.First(&stored, row.ID).Error)
	assert.True(t, stored.Disabled, "the suspected clone must be disabled although its row was refused")
	assert.Empty(t, auditDescriptions(t, db, EventWebAuthnCloneDetected), "the refused row must not exist")
	var pending []models.PendingAuditEvent
	require.NoError(t, db.Where("event_type = ?", EventWebAuthnCloneDetected).Find(&pending).Error)
	require.Len(t, pending, 1, "the refused row must be owed: a pending_audit_events record committed with the disable")
	assert.Contains(t, pending[0].Event, "credential disabled pending re-registration")
}
