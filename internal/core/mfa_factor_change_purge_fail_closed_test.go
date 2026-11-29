// mfa_factor_change_purge_fail_closed_test.go — PURGE-TX-NOV-1 item 1 (R1.16 class)
// red/green proof.
//
// ActivateMFA and DisableMFA ended the account's other sessions after their
// transaction committed, and a failed purge was only logged and audited: the caller
// was told the factor had changed while a session minted under the old factor set
// stayed live. Neither removed the account's MFA step-up grants at all. Both purges
// now run inside the factor change's transaction, so a failed purge refuses the
// change with the retryable storage fault and a change reported as successful never
// leaves another session or a grant behind.
//
// The session fault is failSessionPurge (WrapTx, so it fires wherever the purge
// runs, before and after the fix); the grant fault drops the grant table.
package core

import (
	"context"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// mfaEnrolPending starts a TOTP enrolment for user 1 and returns its secret.
func mfaEnrolPending(t *testing.T, c *KeyorixCore) string {
	t.Helper()
	_, secret, err := c.BeginMFAEnrollment(context.Background(), 1)
	require.NoError(t, err)
	return secret
}

func mfaCodeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	require.NoError(t, err)
	return code
}

func mfaEnabled(t *testing.T, c *KeyorixCore) bool {
	t.Helper()
	u, err := c.storage.GetUser(context.Background(), 1)
	require.NoError(t, err)
	return u.MFAEnabled
}

func plantStepUpGrant(t *testing.T, c *KeyorixCore, expires time.Time) {
	t.Helper()
	require.NoError(t, c.storage.CreateMFAStepUpGrant(context.Background(), &models.MFAStepUpGrant{
		UserID: 1, Purpose: models.MFAStepUpPurposeRestrictedSecretRead, ExpiresAt: expires,
	}))
}

func stepUpGrantCount(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.MFAStepUpGrant{}).Where("user_id = ?", 1).Count(&n).Error)
	return n
}

func TestActivateMFA_SessionPurgeFails_ActivationRefusedOtherSessionCannotSurvive(t *testing.T) {
	t.Parallel()
	c, _, fixed := newMFATestCore(t)
	ctx := context.Background()
	secret := mfaEnrolPending(t, c)
	plantSession(t, c, "raw-callers-own-session")
	plantSession(t, c, "raw-stolen-session")

	base := c.storage
	c.storage = failSessionPurge(base)
	codes, err := c.ActivateMFA(ctx, 1, mfaCodeAt(t, secret, fixed.Add(-30*time.Second)), mfaTestPassword, "raw-callers-own-session")
	c.storage = base

	if err == nil {
		assert.False(t, sessionLive(t, c, "raw-stolen-session"),
			"R1.16: an MFA activation reported as successful must not leave another session live")
	}
	require.Error(t, err, "an activation whose session purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "the refusal is the retryable storage fault")
	assert.Nil(t, codes)
	assert.False(t, mfaEnabled(t, c), "the refused activation leaves MFA off")

	// The retry (a fresh time-step: the first one was burned) goes through and ends
	// every other session; the caller's own stays.
	_, err = c.ActivateMFA(ctx, 1, mfaCodeAt(t, secret, fixed), mfaTestPassword, "raw-callers-own-session")
	require.NoError(t, err)
	assert.True(t, mfaEnabled(t, c))
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
	assert.True(t, sessionLive(t, c, "raw-callers-own-session"))
}

func TestDisableMFA_SessionPurgeFails_DisableRefusedOtherSessionCannotSurvive(t *testing.T) {
	t.Parallel()
	c, _, fixed := newMFATestCore(t)
	ctx := context.Background()
	secret := mfaEnrolPending(t, c)
	_, err := c.ActivateMFA(ctx, 1, mfaCodeAt(t, secret, fixed.Add(-30*time.Second)), mfaTestPassword, "")
	require.NoError(t, err)
	plantSession(t, c, "raw-callers-own-session")
	plantSession(t, c, "raw-stolen-session")

	base := c.storage
	c.storage = failSessionPurge(base)
	err = c.DisableMFA(ctx, 1, mfaCodeAt(t, secret, fixed), "", "raw-callers-own-session")
	c.storage = base

	if err == nil {
		assert.False(t, sessionLive(t, c, "raw-stolen-session"),
			"R1.16: an MFA disable reported as successful must not leave another session live")
	}
	require.Error(t, err, "a disable whose session purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "the refusal is the retryable storage fault")
	assert.True(t, mfaEnabled(t, c), "the refused disable leaves MFA on")

	require.NoError(t, c.DisableMFA(ctx, 1, mfaCodeAt(t, secret, fixed.Add(30*time.Second)), "", "raw-callers-own-session"))
	assert.False(t, mfaEnabled(t, c))
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
	assert.True(t, sessionLive(t, c, "raw-callers-own-session"))
}

// A step-up grant earned before the factor change must not outlive it, on either
// direction of the change.
func TestMFAFactorChange_StepUpGrantsEnded(t *testing.T) {
	t.Parallel()
	c, db, fixed := newMFATestCore(t)
	ctx := context.Background()
	secret := mfaEnrolPending(t, c)

	plantStepUpGrant(t, c, fixed.Add(time.Hour))
	_, err := c.ActivateMFA(ctx, 1, mfaCodeAt(t, secret, fixed.Add(-30*time.Second)), mfaTestPassword, "")
	require.NoError(t, err)
	assert.Zero(t, stepUpGrantCount(t, db), "ActivateMFA must end the step-up grants earned before it")

	plantStepUpGrant(t, c, fixed.Add(time.Hour))
	require.NoError(t, c.DisableMFA(ctx, 1, mfaCodeAt(t, secret, fixed), "", ""))
	assert.Zero(t, stepUpGrantCount(t, db), "DisableMFA must end the step-up grants earned under MFA")
}

func TestActivateMFA_StepUpGrantPurgeFails_ActivationRefused(t *testing.T) {
	t.Parallel()
	c, db, fixed := newMFATestCore(t)
	ctx := context.Background()
	secret := mfaEnrolPending(t, c)
	plantSession(t, c, "raw-stolen-session")
	// The fault: the grant table is gone, so DeleteMFAStepUpGrantsFor fails.
	require.NoError(t, db.Migrator().DropTable(&models.MFAStepUpGrant{}))

	_, err := c.ActivateMFA(ctx, 1, mfaCodeAt(t, secret, fixed.Add(-30*time.Second)), mfaTestPassword, "")
	require.Error(t, err, "an activation whose step-up grant purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable)
	assert.False(t, mfaEnabled(t, c), "the refused activation leaves MFA off")
	assert.True(t, sessionLive(t, c, "raw-stolen-session"), "rolled back with the rest")
}
