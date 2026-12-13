// mfa_code_not_accepted_counter_test.go — AUDIT-OUTAGE-FOLLOWUP-1 item 2: a refused
// second-factor code (POST /auth/mfa/verify) tells the caller how many attempts are
// left before the account locks and for how long, or, once it is locked, when to try
// again (Retry-After). The wording is neutral ("Code not accepted"), because the same
// answer goes to a correct code whose login could not be recorded (#5098): a right and
// a wrong code stay byte-identical, counter included. The counter is shown only on the
// second factor, which is reached only after the password was verified, so the
// password step still answers an unknown user, a wrong password and a locked account
// alike, with no counter (no account enumeration). With the lockout opted out
// (insecure_disable_login_lockout) there is nothing to count: no counter, no
// Retry-After.
//
// Red on main: the answer was "Invalid or expired code" with no counter and no
// Retry-After.
package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// counterEnvPolicy is newMFAAuditRefusalEnv's lockout policy: 3 attempts, the first
// lock lasts 15 minutes.
const (
	counterEnvMaxAttempts = 3
	counterEnvFirstLock   = 15 * time.Minute
)

// counterLeg is one request against a fresh environment: the account starts with
// priorFailures counted (and, when lockedFor > 0, locked for that long), the policy is
// newMFAAuditRefusalEnv's unless optOut, and the code sent is the correct one when
// correct is set, otherwise a wrong one. The refusal (if any) is r's.
type counterLeg struct {
	priorFailures int
	lockedFor     time.Duration
	optOut        bool
	correct       bool
}

func runCounterLeg(t *testing.T, leg counterLeg, r *loginRowRefusal) (httpObservation, *gorm.DB) {
	t.Helper()
	h, secret, fixed, db := newMFAAuditRefusalEnv(t, r)
	if leg.optOut {
		// What wireLoginLockout leaves when insecure_disable_login_lockout is set:
		// the zero (disabled) policy.
		h.coreService.SetLoginLockoutPolicy(core.LoginLockoutPolicy{})
	}
	updates := map[string]any{"failed_login_attempts": leg.priorFailures}
	if leg.priorFailures > 0 {
		updates["last_failed_login_at"] = fixed.Add(-time.Minute)
	}
	if leg.lockedFor > 0 {
		updates["login_locked_until"] = fixed.Add(leg.lockedFor)
		updates["login_lockout_count"] = 1
	}
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Updates(updates).Error)

	code, err := totp.GenerateCode(secret, fixed)
	require.NoError(t, err)
	if !leg.correct {
		wrong := "000000"
		if code == wrong {
			wrong = "111111"
		}
		code = wrong
	}
	chal, err := h.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	return observeHTTP(t, db, postVerifyMFA(t, h, chal, code)), db
}

type codeNotAcceptedBody struct {
	Message string         `json:"message"`
	Details map[string]any `json:"details"`
}

func decodeCodeNotAccepted(t *testing.T, o httpObservation) codeNotAcceptedBody {
	t.Helper()
	var b codeNotAcceptedBody
	require.NoError(t, json.Unmarshal([]byte(o.body), &b))
	return b
}

// TestVerifyMFA_CodeNotAccepted_ShowsAttemptsLeftAndLockLength: a wrong code with
// attempts to spare says how many are left and how long the lock they lead to lasts.
func TestVerifyMFA_CodeNotAccepted_ShowsAttemptsLeftAndLockLength(t *testing.T) {
	for _, tc := range []struct {
		prior    int
		left     int
		wantText string
	}{
		{0, 2, "Code not accepted. 2 attempts left before sign-in to this account is locked for 15 minutes."},
		{1, 1, "Code not accepted. 1 attempt left before sign-in to this account is locked for 15 minutes."},
	} {
		got, _ := runCounterLeg(t, counterLeg{priorFailures: tc.prior}, &loginRowRefusal{})
		require.Equal(t, http.StatusUnauthorized, got.status)
		b := decodeCodeNotAccepted(t, got)
		assert.Equal(t, tc.wantText, b.Message)
		assert.EqualValues(t, tc.left, b.Details["attempts_remaining"])
		assert.EqualValues(t, counterEnvFirstLock.Seconds(), b.Details["lockout_seconds"])
		assert.Empty(t, got.headers.Get("Retry-After"), "not locked: no Retry-After")
		assert.Equal(t, tc.prior+1, got.lockout.failedAttempts, "the wrong code counts")
	}
}

// TestVerifyMFA_CodeNotAccepted_CorrectCodeDuringOutageIsIdentical is the oracle
// half: at every counter position, including the attempt that trips the lock, a
// correct code whose mfa.login_verified row is refused answers byte-for-byte like a
// wrong code, counter, Retry-After and lockout columns included.
func TestVerifyMFA_CodeNotAccepted_CorrectCodeDuringOutageIsIdentical(t *testing.T) {
	for prior := range counterEnvMaxAttempts {
		control, _ := runCounterLeg(t, counterLeg{priorFailures: prior}, &loginRowRefusal{eventType: "mfa.login_verified"})
		pr := &loginRowRefusal{eventType: "mfa.login_verified"}
		probe, dbp := runCounterLeg(t, counterLeg{priorFailures: prior, correct: true}, pr)
		require.Positive(t, pr.hits.Load(), "prior=%d: the refusal never fired, the code never matched", prior)
		require.Equal(t, http.StatusUnauthorized, control.status)
		requireIdenticalResponse(t, control, probe, "mfa-verify/counter")
		requireNoSession(t, dbp)
		if prior == counterEnvMaxAttempts-1 {
			assert.True(t, probe.lockout.locked, "the last attempt locks for a right code during an outage as for a wrong one")
			assert.Equal(t, "900", probe.headers.Get("Retry-After"))
			assert.Equal(t, "Code not accepted. Sign-in to this account is locked; try again in 15 minutes.",
				decodeCodeNotAccepted(t, probe).Message)
		}
	}
}

// TestVerifyMFA_CodeNotAccepted_LockLandingMidVerifyIsIdentical (#5424): a concurrent
// burst locks the account after VerifyMFACredentials read the user and passed the
// lockout gate, but before the code's verdict. A right code is refused by the lock
// recheck, a wrong code finds the lock in recordFailedLogin; both must report the lock
// the burst set (Retry-After, time left), byte-for-byte alike, neither counted. Red on
// main: the wrong code answered from its pre-lock snapshot, "3 attempts left".
func TestVerifyMFA_CodeNotAccepted_LockLandingMidVerifyIsIdentical(t *testing.T) {
	leg := func(correct bool) (httpObservation, *gorm.DB, int32) {
		r := &loginRowRefusal{}
		h, secret, fixed, db := newMFAAuditRefusalEnv(t, r)
		var bursts atomic.Int32
		r.onSecretRead = func() {
			if bursts.Add(1) > 1 {
				return
			}
			// What a concurrent burst of wrong codes leaves: the first lock, set now.
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Updates(map[string]any{
				"failed_login_attempts": 0, "last_failed_login_at": fixed,
				"login_locked_until": fixed.Add(counterEnvFirstLock), "login_lockout_count": 1,
			}).Error)
		}
		code, err := totp.GenerateCode(secret, fixed)
		require.NoError(t, err)
		if !correct {
			wrong := "000000"
			if code == wrong {
				wrong = "111111"
			}
			code = wrong
		}
		chal, err := h.coreService.CreateMFAChallenge(context.Background(), 1)
		require.NoError(t, err)
		return observeHTTP(t, db, postVerifyMFA(t, h, chal, code)), db, bursts.Load()
	}
	control, _, cb := leg(false)
	probe, dbp, pb := leg(true)
	require.Positive(t, cb, "wrong code: the burst never landed mid-verify")
	require.Positive(t, pb, "right code: the burst never landed mid-verify")

	require.Equal(t, http.StatusUnauthorized, control.status)
	requireIdenticalResponse(t, control, probe, "mfa-verify/lock-mid-verify")
	requireNoSession(t, dbp)
	for name, o := range map[string]httpObservation{"wrong code": control, "right code": probe} {
		assert.Equal(t, "900", o.headers.Get("Retry-After"), name)
		b := decodeCodeNotAccepted(t, o)
		assert.Equal(t, "Code not accepted. Sign-in to this account is locked; try again in 15 minutes.", b.Message, name)
		assert.NotEmpty(t, b.Details["locked_until"], name)
		assert.Equal(t, lockoutColumns{locked: true, lockoutCount: 1}, o.lockout, "%s: the burst's lock is kept, nothing more counted", name)
	}
}

// TestVerifyMFA_CodeNotAccepted_LockedAccountSaysWhenAndSetsRetryAfter: on a locked
// account the correct code is refused like a wrong one, with the time left and
// Retry-After, and nothing more is counted.
func TestVerifyMFA_CodeNotAccepted_LockedAccountSaysWhenAndSetsRetryAfter(t *testing.T) {
	const lockedFor = 10*time.Minute + 30*time.Second
	control, _ := runCounterLeg(t, counterLeg{lockedFor: lockedFor}, &loginRowRefusal{})
	probe, dbp := runCounterLeg(t, counterLeg{lockedFor: lockedFor, correct: true}, &loginRowRefusal{})
	require.Equal(t, http.StatusUnauthorized, control.status)
	requireIdenticalResponse(t, control, probe, "mfa-verify/locked")
	requireNoSession(t, dbp)
	assert.Equal(t, "630", probe.headers.Get("Retry-After"))
	b := decodeCodeNotAccepted(t, probe)
	assert.Equal(t, "Code not accepted. Sign-in to this account is locked; try again in 11 minutes.", b.Message)
	assert.EqualValues(t, 630, b.Details["retry_after_seconds"])
	assert.NotEmpty(t, b.Details["locked_until"])
	assert.Zero(t, probe.lockout.failedAttempts, "a locked account does not count further attempts")
}

// TestVerifyMFA_CodeNotAccepted_LockoutOptOutShowsNoCounter: with the lockout opted
// out there is no counter to show; a right code during an outage and a wrong code
// still answer alike, and neither is counted.
func TestVerifyMFA_CodeNotAccepted_LockoutOptOutShowsNoCounter(t *testing.T) {
	control, _ := runCounterLeg(t, counterLeg{optOut: true}, &loginRowRefusal{eventType: "mfa.login_verified"})
	pr := &loginRowRefusal{eventType: "mfa.login_verified"}
	probe, _ := runCounterLeg(t, counterLeg{optOut: true, correct: true}, pr)
	require.Positive(t, pr.hits.Load())
	requireIdenticalResponse(t, control, probe, "mfa-verify/opt-out")
	b := decodeCodeNotAccepted(t, probe)
	assert.Equal(t, "Code not accepted.", b.Message)
	assert.Nil(t, b.Details)
	assert.Empty(t, probe.headers.Get("Retry-After"))
	assert.Zero(t, probe.lockout.failedAttempts)
}

// TestLogin_PasswordStepShowsNoCounter: the counter lives on the second factor only.
// An unknown user, a wrong password and the correct password of a locked account get
// the same answer from /auth/login, with no counter and no Retry-After.
func TestLogin_PasswordStepShowsNoCounter(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	post := func(h *AuthHandler, username, password string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"username": username, "password": password})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		h.Login(w, httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body)))
		return w
	}
	h1, _, _, _ := newMFAAuditRefusalEnv(t, &loginRowRefusal{})
	unknown := post(h1, "nobody", identityFailClosedTestPassword)
	h2, _, _, _ := newMFAAuditRefusalEnv(t, &loginRowRefusal{})
	wrong := post(h2, "alice", "wrong-password-xyz")
	h3, _, fixed, db3 := newMFAAuditRefusalEnv(t, &loginRowRefusal{})
	require.NoError(t, db3.Model(&models.User{}).Where("id = ?", 1).Updates(map[string]any{
		"login_locked_until": fixed.Add(time.Hour), "login_lockout_count": 1,
	}).Error)
	locked := post(h3, "alice", identityFailClosedTestPassword)

	for name, w := range map[string]*httptest.ResponseRecorder{"unknown user": unknown, "wrong password": wrong, "locked account": locked} {
		assert.Equal(t, http.StatusUnauthorized, w.Code, name)
		assert.Equal(t, unknown.Body.String(), w.Body.String(), "%s: the password step must not tell these apart", name)
		assert.NotContains(t, w.Body.String(), "details", name)
		assert.NotContains(t, w.Body.String(), "attempt", name)
		assert.Empty(t, w.Header().Get("Retry-After"), name)
	}
}
