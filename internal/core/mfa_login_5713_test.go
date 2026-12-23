// mfa_login_5713_test.go — regression tests for #5713 on
// VerifyMFACredentials (POST /auth/mfa/verify's core).
//
// #5713: consumeRecoveryCodeUnlessLocked (#5612/#5704) reads the account's
// lock state a second time AFTER the recovery code was consumed. A storage
// fault on that read came back as a pre-verdict error: 503 "unavailable",
// not counted toward the lockout, slot released. A wrong code never reaches
// that read (401, counted), so the status and the lockout cost answered "was
// the recovery code right?" under a storage fault (#2888/#2894 class).
//
// What these do NOT verify: the HTTP status mapping (handlers tests map
// ErrLoginPostVerdict to the wrong-code 401 already) or the Postgres FOR
// UPDATE row lock (the fault is injected through the storage hook on the
// SQLite harness).
package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// faultLockReadAfterConsume makes LockUserForUpdate fail (or panic) once a
// recovery-code consume has returned true, i.e. exactly on the post-consume
// lock read, and only once (recordFailedLogin's own reads stay healthy). A
// wrong code never arms it.
func faultLockReadAfterConsume(inner corestorage.Storage, panics bool) corestorage.Storage {
	var armed atomic.Bool
	return hooked(inner, &storeHooks{
		WrapTx: true,
		ConsumeMFARecoveryCode: func(next corestorage.Storage, ctx context.Context, uid uint, h string, at time.Time) (bool, error) {
			ok, err := next.ConsumeMFARecoveryCode(ctx, uid, h, at)
			if ok && err == nil {
				armed.Store(true)
			}
			return ok, err
		},
		LockUserForUpdate: func(next corestorage.Storage, ctx context.Context, id uint) (*models.User, error) {
			if armed.CompareAndSwap(true, false) {
				if panics {
					panic("injected post-consume lock read panic")
				}
				return nil, errors.New("injected post-consume lock read fault")
			}
			return next.LockUserForUpdate(ctx, id)
		},
	})
}

// mfaLoginOutcome is what an attacker or the lockout can observe of one
// second-factor attempt.
type mfaLoginOutcome struct {
	unavailable bool // answered 503, slot released
	postVerdict bool // answered like a wrong code, auth.login_error
	failures    int  // failed_login_attempts after the attempt
}

func runMFALogin5713(t *testing.T, code func(codes []string) string, panics bool) (mfaLoginOutcome, int64) {
	t.Helper()
	ctx, verdict := WithLoginVerdict(context.Background())
	c, db, fixed := newMFATestCore(t)
	c.loginLockout = recoveryReauthPolicy
	_, codes := activateMFAForTest(t, c, fixed)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	c.storage = faultLockReadAfterConsume(c.storage, panics)

	var session *models.Session
	require.NotPanics(t, func() {
		session, _, _, _, err = c.VerifyMFALoginPending(ctx, ch, code(codes), "ua", "203.0.113.5")
	}, "a fault after the code matched must come back as an error, not a panic (500)")
	require.Error(t, err)
	require.Nil(t, session, "a refused login mints no session")
	if !errors.Is(err, ErrMFAVerificationUnavailable) {
		assert.True(t, verdict.Reached(), "a counted refusal keeps the login-attempt slot")
	}
	return mfaLoginOutcome{
		unavailable: errors.Is(err, ErrMFAVerificationUnavailable),
		postVerdict: errors.Is(err, ErrLoginPostVerdict),
		failures:    reloadUser(t, db).FailedLoginAttempts,
	}, unusedRecoveryCodes(t, db)
}

func TestVerifyMFALogin_PostConsumeLockReadFaultAnsweredLikeWrongCode_5713(t *testing.T) {
	t.Parallel()
	wrong, _ := runMFALogin5713(t, func([]string) string { return "AAAAAAAAAA" }, false)
	require.Equal(t, mfaLoginOutcome{failures: 1}, wrong, "control: a wrong recovery code is counted and not unavailable")

	got, unused := runMFALogin5713(t, func(codes []string) string { return codes[0] }, false)
	assert.False(t, got.unavailable, "a fault after the code matched must not answer 503 (a wrong code never gets it)")
	assert.True(t, got.postVerdict, "post-verdict: answered like a wrong code and audited auth.login_error")
	assert.Equal(t, wrong.failures, got.failures, "the fault must cost the lockout exactly what a wrong code costs")
	assert.Equal(t, int64(mfaRecoveryCodeCount), unused, "the consume rolled back with the refused login: the code was never accepted")
}

func TestVerifyMFALogin_PostConsumeLockReadPanicAnsweredLikeWrongCode_5713(t *testing.T) {
	t.Parallel()
	got, unused := runMFALogin5713(t, func(codes []string) string { return codes[0] }, true)
	assert.False(t, got.unavailable)
	assert.True(t, got.postVerdict)
	assert.Equal(t, 1, got.failures)
	assert.Equal(t, int64(mfaRecoveryCodeCount), unused)
}
