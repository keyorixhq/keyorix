package core

import (
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// LoginLockoutStatus is what a refused second factor may tell the caller about the
// account's lockout (AUDIT-OUTAGE-FOLLOWUP-1 item 2): either how many attempts are
// left and how long the lock they lead to lasts, or, once locked, how long until the
// next attempt is accepted.
//
// It is read only on the second factor, which is reached only after the password was
// verified, so it never tells an unknown account from a known one. It is computed
// from the account's lockout state as the refusal left it, and every refusal on that
// path settles that state the same way for a right and a wrong code (#2894, #5098), so
// it is identical for both. That includes a lock a concurrent burst set after the
// caller read the user: a right code sees it in recheckLoginLockFailClosed, a wrong one
// in recordFailedLogin, and both copy the stored lock onto the struct (#5424).
type LoginLockoutStatus struct {
	// Locked is set when the account refuses every login until RetryAfter has passed.
	Locked bool
	// LockedUntil is the stored end of the lock; nil when the failures inside
	// Window are spent without a stored lock (the lockout columns could not be
	// written, auth_budget.go), whose end is not known exactly: RetryAfter is then
	// the whole Window, an upper bound.
	LockedUntil *time.Time
	RetryAfter  time.Duration
	// AttemptsRemaining is the number of failed attempts left before the lock, and
	// NextLockout how long that lock will last. Zero when Locked.
	AttemptsRemaining int
	NextLockout       time.Duration
}

// LoginLockoutStatusFor reports user's lockout status after a refused second factor.
// ok is false when the lockout is disabled (security.login_lockout.
// insecure_disable_login_lockout) or user is nil: there is nothing to count. It reads
// no storage: user must carry the lockout columns as the refusal left them
// (recordFailedLogin reflects what it persisted onto the struct it is given).
func (c *KeyorixCore) LoginLockoutStatusFor(user *models.User) (status LoginLockoutStatus, ok bool) {
	if user == nil || !c.loginLockout.Enabled {
		return LoginLockoutStatus{}, false
	}
	now := c.now()
	if user.LoginLockedUntil != nil && now.Before(*user.LoginLockedUntil) {
		until := *user.LoginLockedUntil
		return LoginLockoutStatus{Locked: true, LockedUntil: &until, RetryAfter: until.Sub(now)}, true
	}
	// The same test loginLocked applies to the next attempt.
	if c.accountFailuresSpent(user) {
		return LoginLockoutStatus{Locked: true, RetryAfter: c.loginLockout.Window}, true
	}
	stored := 0
	if user.LastFailedLoginAt != nil && now.Sub(*user.LastFailedLoginAt) <= c.loginLockout.Window {
		stored = user.FailedLoginAttempts
	}
	b := c.accountBudget()
	mem := c.authBudgetFallback(b).count(accountBudgetKey(user.ID), now.Add(-b.window), true)
	// While failures are counted in memory, the fallback limit may bind first.
	left := min(c.loginLockout.MaxAttempts-stored-mem, c.fallbackLimit(b)-mem)
	return LoginLockoutStatus{AttemptsRemaining: left, NextLockout: c.loginLockout.cooldownFor(user.LoginLockoutCount + 1)}, true
}
