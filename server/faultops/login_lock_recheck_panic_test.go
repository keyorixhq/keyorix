// login_lock_recheck_panic_test.go — LOGIN-LOCK-PANIC-1 (SESSION-FAULT-TRIAGE-1
// Defect A): a storage fault on the account's lockout row during a password
// login is answered the same whether the password was right or wrong.
//
// With lockout enabled, a correct password re-checks the lock under the row lock
// after the compare (recheckLoginLockFailClosed: WithTransaction ->
// LockUserForUpdate) and a wrong one counts the failure (recordFailedLogin: the
// same two calls). A PANIC there reached the Recovery middleware: a correct
// password got 500 where a plain wrong password gets 401, so the status code
// answered "was the password right?". Core now turns both panics into an error
// wrapping ErrLoginLockoutUnavailable, which the handler answers with the
// wrong-password 401, keeps the slot for, and audits with one auth.login_error
// record that names no verdict.
//
// The world runs with lockout OFF (world_test.go), where neither call happens,
// so every case here builds its own world and turns lockout on first.
package faultops

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// lockoutRowFaultObservation is what a caller and an operator can see of one
// login: the response, the login-outcome audit event types it added, and the
// LoginAttempt (per-IP slot) and Session rows it added.
type lockoutRowFaultObservation struct {
	status       int
	body         string
	loginEvents  []string
	slotsAdded   int64
	sessionAdded int64
	fired        bool
}

// observeLockoutRowFault drives one POST /auth/login on a fresh world with
// lockout enabled and spec armed (nil arms nothing).
func observeLockoutRowFault(t *testing.T, password string, spec *faultstorage.FaultSpec) lockoutRowFaultObservation {
	t.Helper()
	w := newFaultWorld(t, nil)
	w.core.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: 5, Window: 15 * time.Minute,
		BaseCooldown: time.Minute, MaxCooldown: 15 * time.Minute,
	})
	drainAllBackgroundGoroutines()
	var lastAudit uint
	var slots0, sessions0 int64
	w.db.Model(&models.AuditEvent{}).Select("COALESCE(MAX(id), 0)").Scan(&lastAudit)
	w.db.Model(&models.LoginAttempt{}).Count(&slots0)
	w.db.Model(&models.Session{}).Count(&sessions0)

	w.faulty.Arm(spec)
	st, body, err := httpJSON(context.Background(), w, http.MethodPost, "/auth/login", map[string]any{
		"username": "faultadmin", "password": password,
	})
	fired := w.faulty.Fired()
	w.faulty.Arm(nil)
	if err != nil {
		t.Fatalf("POST /auth/login: %v", err)
	}
	drainAllBackgroundGoroutines()

	var types []string
	w.db.Model(&models.AuditEvent{}).Where("id > ?", lastAudit).Order("id").Pluck("event_type", &types)
	var login []string
	for _, ty := range types {
		if strings.HasPrefix(ty, "auth.login") {
			login = append(login, ty)
		}
	}
	var slots1, sessions1 int64
	w.db.Model(&models.LoginAttempt{}).Count(&slots1)
	w.db.Model(&models.Session{}).Count(&sessions1)
	return lockoutRowFaultObservation{
		status: st, body: string(body), loginEvents: login,
		slotsAdded: slots1 - slots0, sessionAdded: sessions1 - sessions0, fired: fired,
	}
}

// TestLoginLockoutRowFault_AnswerDoesNotDependOnThePassword is the matrix: for
// each fault on the lockout row (the first WithTransaction and the first
// LockUserForUpdate of the request, as a panic and as an error), a correct and
// a wrong password must both get exactly the plain wrong-password response, add
// the same login-outcome audit events and the same slot, and mint no session.
func TestLoginLockoutRowFault_AnswerDoesNotDependOnThePassword(t *testing.T) {
	plain := observeLockoutRowFault(t, faultAdminPassword+"-wrong", nil)
	if plain.status != http.StatusUnauthorized {
		t.Fatalf("calibration: a plain wrong password got %d %s, want 401", plain.status, plain.body)
	}
	for _, method := range []string{"WithTransaction", "LockUserForUpdate"} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindPanic, faultstorage.KindError} {
			t.Run(fmt.Sprintf("%s#1/%s", method, kind), func(t *testing.T) {
				spec := func() *faultstorage.FaultSpec {
					return &faultstorage.FaultSpec{Method: method, NthCall: 1, Kind: kind,
						Err: fmt.Errorf("injected: %s", method)}
				}
				correct := observeLockoutRowFault(t, faultAdminPassword, spec())
				wrong := observeLockoutRowFault(t, faultAdminPassword+"-wrong", spec())
				for name, o := range map[string]lockoutRowFaultObservation{"correct": correct, "wrong": wrong} {
					if !o.fired {
						t.Fatalf("%s password: the fault never fired", name)
					}
					if o.status != plain.status || o.body != plain.body {
						t.Errorf("%s password got %d %s, a plain wrong password gets %d %s: the response "+
							"answers whether the password was right", name, o.status, o.body, plain.status, plain.body)
					}
					if o.sessionAdded != 0 {
						t.Errorf("%s password: %d session(s) minted", name, o.sessionAdded)
					}
				}
				if correct.status != wrong.status || correct.body != wrong.body {
					t.Errorf("correct got %d %s, wrong got %d %s", correct.status, correct.body, wrong.status, wrong.body)
				}
				if !slices.Equal(correct.loginEvents, wrong.loginEvents) {
					t.Errorf("login audit events differ: correct %v, wrong %v", correct.loginEvents, wrong.loginEvents)
				}
				if correct.slotsAdded != wrong.slotsAdded {
					t.Errorf("slots differ: correct added %d, wrong added %d", correct.slotsAdded, wrong.slotsAdded)
				}
			})
		}
	}
}
