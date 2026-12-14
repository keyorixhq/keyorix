// mfa_recovery_reauth_commit_outcome_test.go — #5422: a recovery-code re-auth
// (DisableMFA, RegenerateMFARecoveryCodes) whose transaction asked to commit and
// then failed has an unknown outcome: the change may have landed with the code
// consumed. It is the retryable 503 of commitOutcomeUnknown, as on the password
// path, never the wrong-code answer: not counted toward the lockout, no
// mfa.error row. The tests also pin what a retry meets when the commit landed.
//
// Red on main: the answer was "invalid code or password", counted, audited
// mfa.error, while MFA was already off (disable) or the old set already replaced
// by codes the caller never received (regenerate).
package core

import (
	"context"
	"testing"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// The commit of the recovery-code transaction lands and its acknowledgement is
// lost (WithTransaction#1 is that transaction on both paths: the reads before it
// are not transactional). A retry with the same code meets "MFA is not enabled",
// uncounted.
func TestRecoveryReauth_CommitAckLost_DisableIs503AndRetryMeetsMFAOff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	_, codes := activateMFAForTest(t, c, fixed)

	fs, restore := armFault(c, "WithTransaction", faultstorage.KindEffectThenError)
	err := c.DisableMFA(ctx, 1, codes[0], "", "")
	restore()
	require.True(t, fs.Fired(), "the commit fault must have been reached")
	require.ErrorIs(t, err, ErrStorageReadUnavailable, "the retryable 503, not a verdict on the code")
	assert.NotErrorIs(t, err, ErrReauthRejected)
	assert.Equal(t, StorageReadUnavailableMessage, err.Error())

	assert.False(t, mfaEnabledInDB(t, db), "the commit landed: MFA is off")
	assert.Zero(t, failedLoginCount(t, db), "a matched code whose commit outcome is unknown is not counted")
	assert.Empty(t, auditDescriptions(t, db, "mfa.error"), "not audited as a refused change")
	assert.Empty(t, auditDescriptions(t, db, "mfa.failed"))
	assert.NotEmpty(t, auditDescriptions(t, db, "mfa.disabled"), "the change's own row committed with it")

	// Retry, same code: MFA is already off, nothing to re-authenticate.
	err = c.DisableMFA(ctx, 1, codes[0], "", "")
	require.Error(t, err)
	assert.Equal(t, "MFA is not enabled", err.Error())
	assert.Zero(t, failedLoginCount(t, db), "the retry is not counted either")
}

// The same fault on a regenerate: the old set was replaced by codes the caller
// never received. A retry with any old recovery code is a wrong code (the set is
// gone) and counts; the password alone is not a proof for an MFA account. The
// safe retry is a TOTP code, which issues a fresh set. A user who no longer has
// the TOTP device is left without a deliverable recovery code (an administrator
// MFA reset): delivering the set from the first request needs a read-back of the
// committed codes, which this path does not have (#5422 follow-up).
func TestRecoveryReauth_CommitAckLost_RegenerateIs503AndTOTPRetryIssuesAFreshSet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	secret, codes := activateMFAForTest(t, c, fixed)

	fs, restore := armFault(c, "WithTransaction", faultstorage.KindEffectThenError)
	got, err := c.RegenerateMFARecoveryCodes(ctx, 1, codes[0], "")
	restore()
	require.True(t, fs.Fired(), "the commit fault must have been reached")
	require.ErrorIs(t, err, ErrStorageReadUnavailable, "the retryable 503, not a verdict on the code")
	assert.NotErrorIs(t, err, ErrReauthRejected)
	assert.Nil(t, got, "no codes are delivered while the outcome is unknown")

	assert.True(t, mfaEnabledInDB(t, db))
	assert.Equal(t, int64(mfaRecoveryCodeCount), unusedRecoveryCodes(t, db), "the commit landed: a full new set")
	assert.Zero(t, failedLoginCount(t, db), "a matched code whose commit outcome is unknown is not counted")
	assert.Empty(t, auditDescriptions(t, db, "mfa.error"), "not audited as a refused change")
	assert.NotEmpty(t, auditDescriptions(t, db, "mfa.recovery_codes_regenerated"))

	// Retry with an old code: the set it belonged to was replaced.
	_, err = c.RegenerateMFARecoveryCodes(ctx, 1, codes[1], "")
	require.ErrorIs(t, err, ErrReauthRejected)
	assert.Equal(t, 1, failedLoginCount(t, db), "an old code after a landed regenerate is a wrong code")
	assert.Empty(t, auditDescriptions(t, db, "mfa.error"))

	// The password alone is no proof for an MFA account.
	_, err = c.RegenerateMFARecoveryCodes(ctx, 1, "", mfaTestPassword)
	require.ErrorIs(t, err, ErrReauthRejected)

	// Retry with a TOTP code: a fresh set, delivered.
	totpCode, err := totp.GenerateCode(secret, fixed)
	require.NoError(t, err)
	fresh, err := c.RegenerateMFARecoveryCodes(ctx, 1, totpCode, "")
	require.NoError(t, err)
	assert.Len(t, fresh, mfaRecoveryCodeCount)
}
