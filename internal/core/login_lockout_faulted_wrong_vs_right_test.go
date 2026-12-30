package core

// login_lockout_faulted_wrong_vs_right_test.go — LOGIN-SWEEP-HITS-1 item 2
// (LOGIN-LOCK-PANIC-1 LEFTOVERS 2). The SAME storage fault, LockUserForUpdate#1
// as an error, lands on a different call for each password:
//
//   - wrong password: recordFailedLogin's own row lock. The count cannot be
//     written, so it goes to the in-memory fallback (budgetRecordFallback) and
//     core writes auth.rate_limit_error.
//   - right password: recheckLoginLockFailClosed's row lock. The recheck fails
//     closed (ErrLoginPostVerdict) and recordFailedLogin then runs on a healthy
//     call (LockUserForUpdate#2), so the count is persisted; no
//     auth.rate_limit_error.
//
// What this test pins: the lockout trips at the same attempt either way, on the
// core that saw the fault. A faulted attempt at MaxAttempts-1 locks the account
// for both passwords (the in-memory count adds to the stored one,
// accountFailuresSpent), and one at MaxAttempts-2 locks neither. The next
// attempt with the correct password gets the same answer for both.
//
// What it does not pin, and who can see it (the answer recorded for item 2):
// the stored lockout columns and the audit trail differ between the two cases.
// After the wrong-password case the user row still holds MaxAttempts-1
// failures and no login_locked_until, and auth.rate_limit_error exists; after
// the right-password case the row holds the lock and no such audit row exists.
// The login caller cannot see either: /auth/login answers both with the same
// 401, and the next attempt with the same lock refusal. Both are readable only
// through routes gated by RequirePermission, which checks the GLOBAL scope:
// GET /api/v1/users/{id} (users.read; it returns login_locked_until and
// failed_login_attempts) and GET /api/v1/audit/logs (audit.read). Global
// holders of those permissions are administrators and the read-only roles
// viewer and system_auditor. Project-scoped roles (project_viewer,
// project_auditor and so on) cannot read either route. So yes, a non-admin
// (viewer, system_auditor) can see the difference, but it tells them nothing
// new: the same audit trail already names the verdict of THIS attempt by
// design (#2888, LogAuthError): the right password is audited as
// auth.login_error "denied by a storage error AFTER the password matched", the
// wrong one as auth.login_failed. auth.rate_limit_error and the lock columns
// repeat that, to the same readers; the login caller sees none of it.
//
// Scope: one core, as on a single replica. The in-memory count is per
// process, so on a second replica the wrong-password case is not locked until
// its stored count reaches MaxAttempts (the documented ADR-040 fallback; see
// the session report). The panic kind of the same fault needs #6274 first:
// before it, a panic in recordFailedLogin is not recovered.

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestLoginLockout_FaultedWrongAndRightPasswordTripAtTheSameAttempt(t *testing.T) {
	t.Parallel()

	// run puts the account at stored failures, then sends password with
	// LockUserForUpdate#1 failing, then sends the correct password with no fault.
	// It returns the error of that last attempt (nil means it logged in).
	run := func(t *testing.T, stored int, password string) error {
		c, db, clock := newLockoutTestCore(t, true)
		setFailedAttempts(t, db, stored, *clock)

		base := c.storage
		fs := faultstorage.NewFaultyStorage(base, &faultstorage.FaultSpec{
			Method: "LockUserForUpdate", NthCall: 1, Kind: faultstorage.KindError,
			Err: errors.New("injected: LockUserForUpdate"),
		})
		c.storage = fs
		require.Error(t, login(c, password), "the faulted attempt must be refused")
		c.storage = base
		require.True(t, fs.Fired(), "LockUserForUpdate#1 must have been reached")
		return login(c, lockoutTestPassword)
	}

	maxAttempts := 3 // newLockoutTestCore's MaxAttempts
	for _, tc := range []struct {
		name   string
		stored int
		locked bool
	}{
		{"faulted attempt at MaxAttempts-1 locks", maxAttempts - 1, true},
		{"faulted attempt at MaxAttempts-2 does not lock", maxAttempts - 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wrong := run(t, tc.stored, "wrong-password")
			right := run(t, tc.stored, lockoutTestPassword)
			if tc.locked {
				require.Error(t, wrong, "wrong password + fault: the next correct login must be refused")
				require.Error(t, right, "right password + fault: the next correct login must be refused")
				assert.Equal(t, wrong.Error(), right.Error(), "the lock refusal must read the same for both")
				assert.Contains(t, wrong.Error(), "temporarily locked")
				return
			}
			assert.NoError(t, wrong, "wrong password + fault must not lock one attempt early")
			assert.NoError(t, right, "right password + fault must not lock one attempt early")
		})
	}
}

// setFailedAttempts writes n stored failures, the last one at now.
func setFailedAttempts(t *testing.T, db *gorm.DB, n int, now time.Time) {
	t.Helper()
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Updates(map[string]any{
		"failed_login_attempts": n, "last_failed_login_at": now,
		"login_locked_until": nil, "login_lockout_count": 0,
	}).Error)
}
