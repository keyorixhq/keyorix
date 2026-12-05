// reauth_budget_test.go — AUTH-2 item 4: the authenticated second-factor
// re-checks (MFA activate / disable / recovery-code regenerate, step-up,
// passkey delete) take a guessable code or password and fed only the
// per-account lockout. They now spend the same per-IP login budget as
// /auth/login: a rejected code keeps its slot, any other outcome hands it back.
// (Passkey register-finish is pinned by the route guard; its body needs a
// parsed attestation before the check is reached.)
package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// newReauthBudgetEnv is setupMFAStepUpTest plus the login_attempts table, with
// TOTP activated for alice. The account lockout stays off (NewKeyorixCore's
// default), so the per-IP budget is what these tests see. The core's clock is
// frozen at setup, so the TOTP steps it accepts (its step and ±1) cannot move
// while a test runs; wrongTOTPCode picks a guess against exactly those steps.
func newReauthBudgetEnv(t *testing.T) (*AuthHandler, *gorm.DB, string, time.Time) {
	t.Helper()
	h, coreService, db := setupMFAStepUpTest(t)
	require.NoError(t, db.AutoMigrate(&models.LoginAttempt{}, &models.WebAuthnCredential{}))
	now := time.Now()
	coreService.SetClockForTesting(func() time.Time { return now })
	secret, _ := activateMFAForStepUpTest(t, coreService)
	return h, db, secret, now
}

// wrongTOTPCode returns a six-digit code that is not the code of any step the
// server accepts at now (#4749). A fixed "000000" is not wrong by
// construction: it is the real code of about one step in a million, and a
// merge-group run hit one (the "wrong" guess disabled MFA). The result is still
// TOTP-shaped, so the guess is evaluated as a code, not skipped as malformed.
func wrongTOTPCode(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	valid := map[string]bool{}
	for delta := -2; delta <= 2; delta++ { // the server's ±1, plus a step of margin
		code, err := totp.GenerateCode(secret, now.Add(time.Duration(delta)*30*time.Second))
		require.NoError(t, err)
		valid[code] = true
	}
	for n := 0; ; n++ {
		if code := fmt.Sprintf("%06d", n); !valid[code] {
			return code
		}
	}
}

// The premise #4749 broke: at this instant "000000" is the real code of this
// secret, so a constant guess would be accepted; wrongTOTPCode must not return it
// or the code of any neighbouring step.
func TestWrongTOTPCode_IsWrongWhenZeroIsTheRealCode(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	at := time.Unix(1780995600, 0) // 2026-06-09T09:00:00Z
	actual, err := totp.GenerateCode(secret, at)
	require.NoError(t, err)
	require.Equal(t, "000000", actual, "fixture: the collision this test is about")

	code := wrongTOTPCode(t, secret, at)
	require.Regexp(t, `^[0-9]{6}$`, code)
	for delta := -1; delta <= 1; delta++ {
		stepCode, err := totp.GenerateCode(secret, at.Add(time.Duration(delta)*30*time.Second))
		require.NoError(t, err)
		require.NotEqual(t, stepCode, code, "step %+d", delta)
	}
}

// reauthEffects is everything a wrongly accepted guess on one of the routes
// would change: MFA on/off and its secret (disable), the recovery codes
// (disable, regenerate) and the step-up grants (stepup). webauthn_delete names
// a passkey the fixture never creates, so it has no effect to watch here.
type reauthEffects struct {
	MFAEnabled    bool
	Secrets       int64
	RecoveryCodes []string
	Grants        int64
}

func reauthEffectsOf(t *testing.T, db *gorm.DB) reauthEffects {
	t.Helper()
	var e reauthEffects
	var u models.User
	require.NoError(t, db.First(&u, 1).Error)
	e.MFAEnabled = u.MFAEnabled
	require.NoError(t, db.Model(&models.MFASecret{}).Where("user_id = ?", 1).Count(&e.Secrets).Error)
	require.NoError(t, db.Model(&models.MFARecoveryCode{}).Where("user_id = ?", 1).Order("code_hash").Pluck("code_hash", &e.RecoveryCodes).Error)
	require.NoError(t, db.Model(&models.MFAStepUpGrant{}).Where("user_id = ?", 1).Count(&e.Grants).Error)
	return e
}

func reauthRequest(t *testing.T, method, path string, body any, urlParams map[string]string) *http.Request {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	r := withUserContext(httptest.NewRequest(method, path, bytes.NewReader(raw)), 1)
	if len(urlParams) > 0 {
		rctx := chi.NewRouteContext()
		for k, v := range urlParams {
			rctx.URLParams.Add(k, v)
		}
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	}
	return r
}

type reauthRoute struct {
	name    string
	handler func(h *AuthHandler) http.HandlerFunc
	method  string
	path    string
	params  map[string]string
}

var reauthBudgetRoutes = []reauthRoute{
	{"activate", func(h *AuthHandler) http.HandlerFunc { return h.ActivateMFA }, http.MethodPost, "/auth/mfa/activate", nil},
	{"disable", func(h *AuthHandler) http.HandlerFunc { return h.DisableMFA }, http.MethodPost, "/auth/mfa/disable", nil},
	{"regenerate", func(h *AuthHandler) http.HandlerFunc { return h.RegenerateRecoveryCodes }, http.MethodPost, "/auth/mfa/recovery-codes/regenerate", nil},
	{"stepup", func(h *AuthHandler) http.HandlerFunc { return h.MFAStepUp }, http.MethodPost, "/auth/mfa/stepup", nil},
	{"webauthn_delete", func(h *AuthHandler) http.HandlerFunc { return h.DeleteWebAuthnCredential }, http.MethodDelete, "/auth/webauthn/credentials/7", map[string]string{"id": "7"}},
}

func TestReauthRoutes_WrongCodesSpendTheLoginBudget(t *testing.T) {
	for _, rt := range reauthBudgetRoutes {
		t.Run(rt.name, func(t *testing.T) {
			h, db, secret, now := newReauthBudgetEnv(t)
			wrong := map[string]string{"code": wrongTOTPCode(t, secret, now), "password": "wrong-guess"}
			before := reauthEffectsOf(t, db)
			for i := range core.LoginMaxAttempts {
				w := httptest.NewRecorder()
				rt.handler(h)(w, reauthRequest(t, rt.method, rt.path, wrong, rt.params))
				require.NotEqual(t, http.StatusTooManyRequests, w.Code, "guess %d: %s", i+1, w.Body.String())
				require.NotEqual(t, http.StatusOK, w.Code, "guess %d: %s", i+1, w.Body.String())
			}
			require.EqualValues(t, core.LoginMaxAttempts, loginAttemptsFor(t, db), "every rejected guess keeps its slot")
			require.True(t, before.MFAEnabled)
			require.Equal(t, before, reauthEffectsOf(t, db), "no wrong guess changed the account")

			w := httptest.NewRecorder()
			rt.handler(h)(w, reauthRequest(t, rt.method, rt.path, wrong, rt.params))
			require.Equal(t, http.StatusTooManyRequests, w.Code, "budget spent: %s", w.Body.String())
			require.Equal(t, http.StatusTooManyRequests, postLoginAs(t, h, "wrong-guess").Code, "one budget, shared with /auth/login")
		})
	}
}

// Equivalence: a correct code still works and costs no slot.
func TestMFAStepUp_CorrectCodeReturnsTheSlot(t *testing.T) {
	h, db, secret, now := newReauthBudgetEnv(t)
	code, err := totp.GenerateCode(secret, now)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	h.MFAStepUp(w, reauthRequest(t, http.MethodPost, "/auth/mfa/stepup", map[string]string{"code": code}, nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Zero(t, loginAttemptsFor(t, db))
}

// A refusal that evaluated no credential (MFA not enabled) hands the slot back.
func TestDisableMFA_NotEnabledReturnsTheSlot(t *testing.T) {
	h, _, db := setupMFAStepUpTest(t)
	require.NoError(t, db.AutoMigrate(&models.LoginAttempt{}))
	w := httptest.NewRecorder()
	h.DisableMFA(w, reauthRequest(t, http.MethodPost, "/auth/mfa/disable", map[string]string{"code": "000000"}, nil))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Zero(t, loginAttemptsFor(t, db))
}
