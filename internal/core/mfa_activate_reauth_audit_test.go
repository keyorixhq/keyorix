package core

// mfa_activate_reauth_audit_test.go — #5087. ActivateMFA re-authenticates with
// the bare password (no second factor yet) and requireReauth then writes
// mfa.reauth_verified fail closed (#4718). When that row does not persist, the
// activation is refused exactly like a wrong password: audited mfa.error,
// counted toward the lockout, and nothing of the activation has run, so the
// enrolment code was not consumed and works once the audit log is back.
//
// This is the outcome server/faultops' by-design rows for /api/v1/auth/mfa/activate
// LogAuditEvent#1 (oracle_a_by_design_entry_post_auth_mfa_activate_reauth_audit*)
// accept; FuzzIOFaultOperations found it as a "partial commit" (#5087).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActivateMFA_ReauthAuditOutage_RefusedLikeAWrongPassword(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = LoginLockoutPolicy{Enabled: true, MaxAttempts: 5, Window: time.Hour, BaseCooldown: 15 * time.Minute, MaxCooldown: time.Hour}
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	_, secret, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	code := totpAt(t, secret, fixed)

	var codes []string
	err = refused(t, o, "mfa.reauth_verified", func() error {
		var err error
		codes, err = c.ActivateMFA(ctx, 1, code, mfaTestPassword, "")
		return err
	})
	require.ErrorIs(t, err, ErrReauthRejected, "a re-auth that cannot be audited must not license the activation")

	_, wrongErr := c.ActivateMFA(ctx, 1, code, mfaTestPassword+"-wrong", "")
	require.ErrorIs(t, wrongErr, ErrReauthRejected)
	assert.Equal(t, wrongErr.Error(), err.Error(), "answered byte-for-byte like a wrong password")
	assert.Equal(t, 2, failedLoginCount(t, db), "counted toward the lockout, like the wrong password")

	assert.Empty(t, codes, "no recovery code may be returned")
	assert.False(t, mfaEnabledInDB(t, db), "MFA must stay off")
	assert.Zero(t, unusedRecoveryCodes(t, db), "no recovery code may be stored")
	assert.Len(t, auditDescriptions(t, db, "mfa.error"), 1, "the refusal is audited apart from a wrong password")
	assert.Empty(t, auditDescriptions(t, db, "mfa.reauth_verified"))

	// The audit log is back: the same code activates, because the refusal came
	// before ActivateMFA's own MarkTOTPStepUsed.
	codes, err = c.ActivateMFA(ctx, 1, code, mfaTestPassword, "")
	require.NoError(t, err)
	assert.Len(t, codes, mfaRecoveryCodeCount)
	assert.True(t, mfaEnabledInDB(t, db))
}
