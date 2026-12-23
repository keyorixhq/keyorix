// mfa_login_5612_test.go — regression tests for #5612 on
// VerifyMFACredentials (POST /auth/mfa/verify's core).
//
// #5612: a valid recovery code used to be consumed BEFORE the post-match lock
// re-check, so a login the re-check refused still spent the code.
//
// What these do NOT verify: the HTTP status mapping (handlers tests) or the
// Postgres FOR UPDATE row lock (the lock state is simulated through the
// storage hook on the SQLite harness).
package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// lockInsideConsume fires the account lock from inside the consume, i.e. after
// every earlier lock check and before the post-match re-check.
func lockInsideConsume(inner corestorage.Storage, now time.Time) corestorage.Storage {
	return hooked(inner, &storeHooks{
		WrapTx: true,
		ConsumeMFARecoveryCode: func(next corestorage.Storage, ctx context.Context, uid uint, h string, at time.Time) (bool, error) {
			ok, err := next.ConsumeMFARecoveryCode(ctx, uid, h, at)
			until := now.Add(time.Hour)
			if uerr := next.UpdateLoginLockoutState(ctx, uid, 0, &now, &until, 1); uerr != nil {
				return false, uerr
			}
			return ok, err
		},
	})
}

func TestVerifyMFALogin_RecoveryCodeNotSpentWhenLockRecheckRefuses_5612(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	_, codes := activateMFAForTest(t, c, fixed)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	c.storage = lockInsideConsume(c.storage, fixed)

	_, _, _, _, err = c.VerifyMFALoginPending(ctx, ch, codes[0], "ua", "203.0.113.5")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "temporarily locked")
	assert.Equal(t, int64(mfaRecoveryCodeCount), unusedRecoveryCodes(t, db), "a refused login must not spend the recovery code")
}

func TestVerifyMFALogin_WrongRecoveryCodeInLockWindowSpendsNothing_5612(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	activateMFAForTest(t, c, fixed)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	c.storage = lockInsideConsume(c.storage, fixed)

	_, _, _, _, err = c.VerifyMFALoginPending(ctx, ch, "AAAAAAAAAA", "ua", "203.0.113.5")
	require.Error(t, err)
	assert.Equal(t, int64(mfaRecoveryCodeCount), unusedRecoveryCodes(t, db))
}

func TestVerifyMFALogin_StaticallyLockedAccountRefusedBeforeRecoveryCode_5612(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	_, codes := activateMFAForTest(t, c, fixed)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	until := fixed.Add(time.Hour)
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Update("login_locked_until", until).Error)

	_, _, _, _, err = c.VerifyMFALoginPending(ctx, ch, codes[0], "ua", "203.0.113.5")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "temporarily locked")
	assert.Equal(t, int64(mfaRecoveryCodeCount), unusedRecoveryCodes(t, db))
}

// Control: with no lock the same hook-free path still consumes and succeeds.
func TestVerifyMFALogin_RecoveryCodeStillSpentOnSuccess_5612(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	_, codes := activateMFAForTest(t, c, fixed)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	_, _, _, _, err = c.VerifyMFALoginPending(ctx, ch, codes[0], "ua", "203.0.113.5")
	require.NoError(t, err)
	assert.Equal(t, int64(mfaRecoveryCodeCount-1), unusedRecoveryCodes(t, db))
}
