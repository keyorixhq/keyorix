// login_lockout_row_fault_audit_difference_test.go — LOCKOUT-FAULTOPS-1 (leftover 2
// of LOGIN-LOCK-PANIC-1): pins the ONE intended difference between a correct and a
// wrong password whose lockout-row access is faulted, so the sentence in
// server/http/INVARIANTS.d/INV-HTTP-login-lockout-row-fault-audit-difference.md is
// checked, not only written.
//
// The fault is single-shot (the first LockUserForUpdate of the request), at
// threshold-1 failures:
//
//   - wrong password: the fault hits the failure COUNT itself. Core counts the
//     attempt in the in-memory budget and writes auth.rate_limit_error (the
//     fallback notice); the stored row keeps its old counter.
//   - correct password: the fault hits the lock RE-CHECK. The count that follows
//     (recordFailedLogin, a later LockUserForUpdate) is not faulted, so it lands in
//     the stored row, trips the lock there (audited account.locked), and no
//     fallback notice is written.
//
// Both leave the account locked for the next attempt, both answer the same 401
// (login_lock_recheck_panic_test.go), and both audit auth.login_error. What differs
// is the lockout bookkeeping an admin reading the audit log sees: account.locked
// (stored lock) against auth.rate_limit_error (memory lock, no account.locked).
package faultops

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const rateLimitFallbackEvent = "auth.rate_limit_error"

type lockoutAuditDifference struct {
	status         int
	events         []string // every audit event type added by the faulted login
	storedLocked   bool     // the stored row carries the lock afterwards
	storedAttempts int      // the stored failure counter afterwards
	followUp       int      // status of an unfaulted correct login right after
}

func observeLockoutAuditDifference(t *testing.T, password string) lockoutAuditDifference {
	t.Helper()
	w := newFaultWorld(t, nil)
	const maxAttempts = 5
	w.core.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: maxAttempts, Window: 15 * time.Minute,
		BaseCooldown: time.Minute, MaxCooldown: 15 * time.Minute,
	})
	if err := w.db.Model(&models.User{}).Where("username = ?", "faultadmin").Updates(map[string]any{
		"failed_login_attempts": maxAttempts - 1, "last_failed_login_at": time.Now(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	drainAllBackgroundGoroutines()
	var lastAudit uint
	w.db.Model(&models.AuditEvent{}).Select("COALESCE(MAX(id), 0)").Scan(&lastAudit)

	w.faulty.Arm(&faultstorage.FaultSpec{Method: "LockUserForUpdate", NthCall: 1, Kind: faultstorage.KindError,
		Err: fmt.Errorf("injected: LockUserForUpdate")})
	st, _, err := httpJSON(context.Background(), w, http.MethodPost, "/auth/login", map[string]any{
		"username": "faultadmin", "password": password,
	})
	fired := w.faulty.Fired()
	w.faulty.Arm(nil)
	if err != nil {
		t.Fatalf("POST /auth/login: %v", err)
	}
	if !fired {
		t.Fatal("the fault never fired")
	}
	drainAllBackgroundGoroutines()

	var events []string
	w.db.Model(&models.AuditEvent{}).Where("id > ?", lastAudit).Order("id").Pluck("event_type", &events)
	var u models.User
	if err := w.db.Where("username = ?", "faultadmin").First(&u).Error; err != nil {
		t.Fatal(err)
	}
	followUp, _, err := httpJSON(context.Background(), w, http.MethodPost, "/auth/login", map[string]any{
		"username": "faultadmin", "password": faultAdminPassword,
	})
	if err != nil {
		t.Fatalf("follow-up POST /auth/login: %v", err)
	}
	return lockoutAuditDifference{
		status: st, events: events,
		storedLocked:   u.LoginLockedUntil != nil && u.LoginLockedUntil.After(time.Now()),
		storedAttempts: u.FailedLoginAttempts, followUp: followUp,
	}
}

func TestLoginLockoutRowFault_AuditDiffersOnlyByTheLockoutBookkeeping(t *testing.T) {
	correct := observeLockoutAuditDifference(t, faultAdminPassword)
	wrong := observeLockoutAuditDifference(t, faultAdminPassword+"-wrong")
	t.Logf("correct: %+v", correct)
	t.Logf("wrong:   %+v", wrong)

	// What the caller sees is identical.
	if correct.status != wrong.status || correct.status != http.StatusUnauthorized {
		t.Errorf("response: correct %d, wrong %d, want both 401", correct.status, wrong.status)
	}
	if correct.followUp != wrong.followUp || correct.followUp == http.StatusOK {
		t.Errorf("the account must be refused on the next attempt after either (correct %d, wrong %d): "+
			"the lockout must trip at the same attempt", correct.followUp, wrong.followUp)
	}
	// The audit log differs in the lockout bookkeeping event and nothing else: a
	// lock tripped in the stored row is audited account.locked; a count that fell
	// back to memory writes the fallback notice instead and no account.locked.
	strip := func(ev []string) []string {
		return slices.DeleteFunc(slices.Clone(ev), func(e string) bool {
			return e == rateLimitFallbackEvent || e == core.EventAccountLocked
		})
	}
	if !slices.Equal(strip(correct.events), strip(wrong.events)) || !slices.Equal(strip(correct.events), []string{"auth.login_error"}) {
		t.Errorf("audit events differ beyond %s / %s: correct %v, wrong %v", rateLimitFallbackEvent, core.EventAccountLocked, correct.events, wrong.events)
	}
	if slices.Contains(correct.events, rateLimitFallbackEvent) || !slices.Contains(correct.events, core.EventAccountLocked) {
		t.Errorf("correct password: the count was stored and tripped the stored lock, want %s and no fallback notice, got %v", core.EventAccountLocked, correct.events)
	}
	if !slices.Contains(wrong.events, rateLimitFallbackEvent) || slices.Contains(wrong.events, core.EventAccountLocked) {
		t.Errorf("wrong password: the count fell back to memory, want the notice %s and no %s, got %v", rateLimitFallbackEvent, core.EventAccountLocked, wrong.events)
	}
	// Where the count lives differs: row for the correct one, memory for the wrong one.
	if !correct.storedLocked {
		t.Errorf("correct password: the count that follows the faulted re-check must trip the stored lock, got %+v", correct)
	}
	if wrong.storedLocked || wrong.storedAttempts != 4 {
		t.Errorf("wrong password: the count is in memory, the stored row must be unchanged (4 attempts, unlocked), got %+v", wrong)
	}
}
