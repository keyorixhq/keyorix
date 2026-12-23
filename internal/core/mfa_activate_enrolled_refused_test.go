package core

import (
	"context"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestActivateMFA_EnrolledAccountRefused: activation is for a pending secret. On an
// enrolled account ActivateMFA used to run again against the ACTIVE secret, with a
// current code as the re-authentication, and insert a second recovery-code set while
// the first stayed valid. It must be refused with ErrMFAAlreadyEnabled before anything
// is written: the recovery codes and the audit trail stay as the first activation left
// them, the activation code is never evaluated, and an original code still works. The
// refusal comes after the re-authentication (refusal parity with a suspended actor,
// INV-CORE-mfa-ops-refuse-inactive-actor), whose proof stays spent.
func TestActivateMFA_EnrolledAccountRefused(t *testing.T) {
	c, db, fixed := newMFATestCore(t)
	ctx := context.Background()
	_, seed, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	first, err := totp.GenerateCode(seed, fixed)
	require.NoError(t, err)
	codes, err := c.ActivateMFA(ctx, 1, first, mfaTestPassword, "")
	require.NoError(t, err)
	require.Len(t, codes, mfaRecoveryCodeCount)

	// Two steps later: a fresh code re-authenticates (password field) and another
	// fresh code is the activation code, the request the old path accepted.
	now := fixed.Add(60 * time.Second)
	c.now = func() time.Time { return now }
	reauth, err := totp.GenerateCode(seed, now.Add(-30*time.Second))
	require.NoError(t, err)
	code, err := totp.GenerateCode(seed, now)
	require.NoError(t, err)

	again, err := c.ActivateMFA(ctx, 1, code, reauth, "")
	require.ErrorIs(t, err, ErrMFAAlreadyEnabled)
	require.Equal(t, ErrMFAAlreadyEnabled.Error(), err.Error(), "the handler passes this text through only on an exact match (mfaSafeMessages)")
	require.Empty(t, again, "no recovery code may be handed out")

	var n int64
	require.NoError(t, db.Model(&models.MFARecoveryCode{}).Where("user_id = 1").Count(&n).Error)
	require.EqualValues(t, mfaRecoveryCodeCount, n, "a refused re-activation added recovery codes")
	// Consume-first: the re-authentication code is spent, the activation code is never evaluated.
	var after models.MFASecret
	require.NoError(t, db.Where("user_id = 1").First(&after).Error)
	require.NotNil(t, after.LastUsedStep)
	require.Equal(t, now.Unix()/30-1, *after.LastUsedStep, "only the re-authentication step may be marked used")
	var audits int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "mfa.activated").Count(&audits).Error)
	require.EqualValues(t, 1, audits, "only the first activation is audited")

	// An original recovery code is still the account's second factor, exactly once.
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	_, _, _, err = c.VerifyMFALogin(ctx, ch, codes[0], "ua", "127.0.0.1")
	require.NoError(t, err)
	ch, err = c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	_, _, _, err = c.VerifyMFALogin(ctx, ch, codes[0], "ua", "127.0.0.1")
	require.Error(t, err, "a recovery code verified twice")
}
