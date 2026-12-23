// mfa_login_5664_test.go — regression test for #5664 on
// VerifyMFACredentials (POST /auth/mfa/verify's core).
//
// #5664: a PENDING (not activated) TOTP secret row used to be answered as a
// storage fault (503, uncounted); it is a confirmed absence of an active
// secret, answered exactly like a wrong code.
//
// Does NOT verify the HTTP status mapping (handlers tests).
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestVerifyMFALogin_PendingTOTPSecretIsConfirmedNegative_5664(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	activateMFAForTest(t, c, fixed)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	// The user disabled MFA and began a new enrolment: the row is pending again.
	require.NoError(t, db.Model(&models.MFASecret{}).Where("user_id = ?", 1).Update("activated", false).Error)

	_, _, _, _, err = c.VerifyMFALoginPending(ctx, ch, "000000", "ua", "203.0.113.5")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrMFAVerificationUnavailable, "a pending secret is not a storage fault")
	assert.NotErrorIs(t, err, ErrMFAVerificationStorageFailure)
	assert.Equal(t, "invalid code", err.Error(), "same refusal as a wrong code")
	assert.Equal(t, 1, failedLoginCount(t, db), "counted like a wrong code")
	assert.NotEmpty(t, auditDescriptions(t, db, "mfa.failed"))
	assert.Empty(t, auditDescriptions(t, db, "mfa.error"), "not audited as an error")
}
