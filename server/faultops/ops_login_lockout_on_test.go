package faultops

import (
	"context"
	"net/http"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// POST /auth/login with the per-account lockout ON (LOCKOUT-FAULTOPS-1, leftover 1
// of LOGIN-LOCK-PANIC-1). The fault world runs with lockout OFF (newWorldCore),
// where recheckLoginLockFailClosed and recordFailedLogin return before touching
// storage, so FuzzStorageFaultOperations never reached the lockout row: a panic
// there answered a correct password 500 against a wrong one's 401 (#6274) and no
// op could have seen it. This variant of the live route turns the lockout on in
// Setup (before any fault is armed; every iteration builds a fresh core, so the
// policy cannot leak into another op) and leaves faultadmin with a failure on
// record, so the success path has a counter to clear (UpdateLoginLockoutState) and
// a refused one has a count to add to.
//
// The op sends the CORRECT password: an op must succeed fault-free (the harness
// skips an op whose reference run fails), so the wrong-password side cannot be a
// catalog op. It is reached all the same: a fault in the lock re-check makes core
// count the attempt (recordFailedLogin), so the count's storage calls run in the
// same request. The registry rows are in
// oracle_a_by_design_entry_post_auth_login_lockout_on_test.go.
//
// Setup is deterministic (fixed policy, fixed counter): oracle (a) compares with an
// independently built reference world.
const (
	loginLockoutOnOpKey = "REST POST /auth/login" + opVariantSep + "lockout_on"

	loginLockoutOnMaxAttempts = 5
	// loginLockoutOnFailures is the failed attempts faultadmin carries into the
	// request: below the threshold even after a refused attempt is counted, so the
	// account stays unlocked and the end state of every row is one counter step.
	loginLockoutOnFailures = 1
)

// loginLockoutOnSetup enables the lockout and gives faultadmin one recent failure.
func loginLockoutOnSetup(ctx context.Context, w *faultWorld) (any, error) {
	w.core.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: loginLockoutOnMaxAttempts, Window: 15 * time.Minute,
		BaseCooldown: time.Minute, MaxCooldown: 15 * time.Minute,
	})
	err := w.db.WithContext(ctx).Model(&models.User{}).Where("username = ?", "faultadmin").
		Updates(map[string]any{
			"failed_login_attempts": loginLockoutOnFailures,
			"last_failed_login_at":  time.Now(),
		}).Error
	return nil, err
}

func loginLockoutOnRequest(password string) func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
	return func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
		st, body, err := httpJSON(ctx, w, http.MethodPost, "/auth/login", map[string]any{
			"username": "faultadmin", "password": password,
		})
		if err != nil {
			return opResult{}, err
		}
		return httpResult(st, body), nil
	}
}

func init() {
	wrongCredentialRequests[loginLockoutOnOpKey] = loginLockoutOnRequest(faultAdminPassword + "-wrong")
	registerOps("login_lockout_on", operation{
		Key:     loginLockoutOnOpKey,
		Setup:   loginLockoutOnSetup,
		Execute: loginLockoutOnRequest(faultAdminPassword),
	})
	registerOverrides("login_lockout_on", map[string]overrideEntry{
		loginLockoutOnOpKey: {StatusFuzzed, "LOCKOUT-FAULTOPS-1: POST /auth/login with the lockout ON (the post-match lock re-check, the failure count and the clear, login_lockout.go)"},
	})
}
