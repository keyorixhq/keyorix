package core

// stepup_grant_audit_test.go — #4718, the step-up and re-auth rows. A grant (the
// WebAuthn re-auth grant, the restricted-read step-up grant, or requireReauth's
// licence to change a factor) that cannot be audited is not issued; the revoke
// of an undelivered step-up grant still revokes when its row is refused, and the
// row is owed.
//
// Red on main: each wrote its row after the commit through c.storage and
// discarded the result, so under an audit outage the grant was issued (or the
// factor change went ahead) and the revoke left no record of its row. The outage
// is failAuditTxStorage (secret_mutation_audit_untagged_test.go), which refuses
// one event type on every handle, transaction-scoped ones included.

import (
	"context"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestStepUpGrantAudit_FinishWebAuthnReauth_AuditOutageIssuesNoGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newWebAuthnSpecTestCore(t)
	seedSpecCredential(t, c, db, 1)
	parsed, challenge := specLoginAssertion(t)
	token, err := c.storeWebAuthnSession(ctx, 1, webauthnReauthSessionPurpose, &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
	require.NoError(t, err)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	o.arm("mfa.reauth_verified")
	err = c.FinishWebAuthnReauth(ctx, 1, token, parsed)
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "the re-auth never wrote its row")
	require.Error(t, err, "a re-auth grant that cannot be audited must not be issued")
	var grants int64
	require.NoError(t, db.Model(&models.MFAStepUpGrant{}).Where("user_id = ? AND purpose = ?", 1, models.MFAStepUpPurposeReauth).Count(&grants).Error)
	assert.Zero(t, grants, "no re-auth grant may exist without its row")
}

// requireReauth is the licence for a factor change: when its row is refused,
// the change does not happen (here: a recovery-code regeneration).
func TestStepUpGrantAudit_RequireReauth_AuditOutageRefusesTheFactorChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	secret, old := activateMFAForTest(t, c, fixed)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	o.arm("mfa.reauth_verified")
	fresh, err := c.RegenerateMFARecoveryCodes(ctx, 1, totpAt(t, secret, fixed), "")
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "requireReauth never wrote its row")
	require.ErrorIs(t, err, ErrReauthRejected, "a re-auth that cannot be audited must not license the change")
	assert.Empty(t, fresh)
	assert.Empty(t, auditDescriptions(t, db, "mfa.recovery_codes_regenerated"), "the change must not have happened")
	assert.EqualValues(t, mfaRecoveryCodeCount, unusedRecoveryCodes(t, db), "the old set must survive")

	// An old code still regenerates once the audit log is back.
	_, err = c.RegenerateMFARecoveryCodes(ctx, 1, old[0], "")
	require.NoError(t, err)
}

func TestStepUpGrantAudit_VerifyMFAStepUp_AuditOutageIssuesNoGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, _, good := newActivatedMFACore(t)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	o.arm("mfa.stepup_verified")
	err := c.VerifyMFAStepUp(ctx, 1, good)
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "the step-up never wrote its row")
	require.Error(t, err, "a step-up grant that cannot be audited must not be issued")
	assert.Zero(t, liveStepUpGrants(t, db), "no step-up grant may be live without its row")
}

// A grant whose write reported an error after it landed is revoked; the revoke is
// never blocked by the audit log, and its refused row is owed.
func TestStepUpGrantAudit_RevokeUndeliveredGrant_AuditOutageStillRevokesAndOwesTheRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, _, good := newActivatedMFACore(t)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	o := &auditOutage{}
	base := c.storage
	c.storage = (&grantFaultStorage{inner: failAuditTxStorage(base, o), mode: grantErrorAfterCommit}).store()

	o.arm(EventUndeliveredStepUpGrantRevoked)
	err := c.VerifyMFAStepUp(ctx, 1, good)
	fired := o.fired()
	o.arm("")
	c.storage = base

	require.Positive(t, fired, "the revoke never wrote its row")
	require.Error(t, err, "the step-up whose grant write failed is denied")
	assert.Zero(t, liveStepUpGrants(t, db), "the undelivered grant must be revoked although its row was refused")
	assert.Zero(t, auditCount(t, db, EventUndeliveredStepUpGrantRevoked), "the refused row must not exist")
	var pending int64
	require.NoError(t, db.Model(&models.PendingAuditEvent{}).Where("event_type = ?", EventUndeliveredStepUpGrantRevoked).Count(&pending).Error)
	assert.EqualValues(t, 1, pending, "the refused row must be owed: a pending_audit_events record committed with the revoke")
}
