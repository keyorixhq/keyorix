package faultops

import (
	"fmt"
	"slices"
)

// End-state predicates of the "REST POST /auth/login#lockout_on" registry rows
// (LOCKOUT-FAULTOPS-1). The lockout is ON there and faultadmin starts with
// loginLockoutOnFailures failed attempts, so a login refused after the password
// matched adds exactly one to the counter: the refusal is counted like a wrong
// password (#2880), and the account stays unlocked (the counter is below the
// threshold after it).

// userLockoutRows returns the faultadmin row's lockout-relevant fields from a
// snapshot's changed User rows.
func lockoutOnChangedUser(before, after dbSnapshot) (map[string]any, string) {
	rows, err := changedRows(before, after, "User")
	if err != nil {
		return nil, err.Error()
	}
	if len(rows) != 1 {
		return nil, fmt.Sprintf("User gained or changed %d rows, want exactly the account's own lockout row", len(rows))
	}
	return rows[0], ""
}

// lockoutOnRefusedState is postVerdictDenialState plus the lockout row: the one
// User row that changed carries the counter one above where it started and no
// lock. A refusal that left the counter alone, counted twice or locked the
// account is not the decided outcome.
func lockoutOnRefusedState(before, after dbSnapshot) string {
	if reason := postVerdictDenialState(before, after); reason != "" {
		return reason
	}
	return lockoutOnCounterAt(before, after, loginLockoutOnFailures+1)
}

// lockoutOnCounterAt requires the single changed User row to hold counter and no
// lock.
func lockoutOnCounterAt(before, after dbSnapshot, counter int) string {
	row, reason := lockoutOnChangedUser(before, after)
	if reason != "" {
		return reason
	}
	if got, _ := row["FailedLoginAttempts"].(float64); int(got) != counter {
		return fmt.Sprintf("User.FailedLoginAttempts is %v, want %d", row["FailedLoginAttempts"], counter)
	}
	// The lock timestamps are not in the snapshot; a tripped lock shows as the
	// escalation counter moving.
	if row["LoginLockoutCount"] != float64(0) {
		return fmt.Sprintf("User.LoginLockoutCount is %v, want 0 (the counter is below the threshold, no lock)", row["LoginLockoutCount"])
	}
	return ""
}

// lockoutOnClearLeftState is the state of a login that succeeded with the clear
// of the failure counter failed (clearLoginFailures is best effort, #6274): the
// session is minted as in the fault-free run and the User row is exactly what it
// was before, so the counter stays where it was. That is the strict side: the
// next wrong password counts from where it left off. The row must not have moved
// in either direction.
func lockoutOnClearLeftState(before, after dbSnapshot) string {
	if !slices.Equal(before.Tables["User"].Rows, after.Tables["User"].Rows) {
		return "User changed: a failed clear must leave the counter row as it was"
	}
	return ""
}

const (
	lockoutOnDesign = "internal/core/login_lockout.go (#6274, LOGIN-LOCK-PANIC-1): with the per-account lockout ON, a storage " +
		"error or panic in the post-match lock re-check, the failure count or the session write is never a verdict of its own: " +
		"the login is refused with the wrong-password 401, audited auth.login_error, counted against the account and the " +
		"LoginAttempt slot kept, and no session is minted."
	lockoutOnWhy = "The credential matched before the storage fault, so the login is refused and must cost the account what a " +
		"wrong password costs: the counter moves one step and the account is not locked early or late. The whole outcome " +
		"(response, slot, audit event, counter) is checked per run."
	lockoutOnProvingTest = "server/faultops/TestLoginLockoutRowFault_AnswerDoesNotDependOnThePassword; " +
		"server/faultops/TestLockoutOnRows_AcceptOnlyTheDecidedState"
)
