package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestLoginLockoutStatusFor pins what a refused second factor may show
// (AUDIT-OUTAGE-FOLLOWUP-1 item 2) against newLockoutTestCore's policy (3 attempts,
// 15m window, 5m first lock, 1h cap), and that Locked always agrees with
// loginLocked, the gate the next attempt meets.
func TestLoginLockoutStatusFor(t *testing.T) {
	t.Parallel()
	at := func(clock *time.Time, d time.Duration) *time.Time { v := clock.Add(d); return &v }

	t.Run("disabled or no user: nothing to show", func(t *testing.T) {
		t.Parallel()
		off, _, _ := newLockoutTestCore(t, false)
		_, ok := off.LoginLockoutStatusFor(&models.User{ID: 1, FailedLoginAttempts: 2})
		assert.False(t, ok, "insecure_disable_login_lockout leaves the zero policy: no counter")
		on, _, _ := newLockoutTestCore(t, true)
		_, ok = on.LoginLockoutStatusFor(nil)
		assert.False(t, ok)
	})

	for _, tc := range []struct {
		name string
		user func(clock *time.Time) *models.User
		want LoginLockoutStatus
	}{
		{"fresh account", func(*time.Time) *models.User { return &models.User{ID: 1} },
			LoginLockoutStatus{AttemptsRemaining: 3, NextLockout: 5 * time.Minute}},
		{"one failure in the window", func(c *time.Time) *models.User {
			return &models.User{ID: 1, FailedLoginAttempts: 1, LastFailedLoginAt: at(c, -time.Minute)}
		}, LoginLockoutStatus{AttemptsRemaining: 2, NextLockout: 5 * time.Minute}},
		{"failures older than the window restart", func(c *time.Time) *models.User {
			return &models.User{ID: 1, FailedLoginAttempts: 2, LastFailedLoginAt: at(c, -16*time.Minute)}
		}, LoginLockoutStatus{AttemptsRemaining: 3, NextLockout: 5 * time.Minute}},
		{"second lock doubles", func(*time.Time) *models.User { return &models.User{ID: 1, LoginLockoutCount: 1} },
			LoginLockoutStatus{AttemptsRemaining: 3, NextLockout: 10 * time.Minute}},
		{"lock expired", func(c *time.Time) *models.User {
			return &models.User{ID: 1, LoginLockedUntil: at(c, -time.Second), LoginLockoutCount: 1}
		}, LoginLockoutStatus{AttemptsRemaining: 3, NextLockout: 10 * time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _, clock := newLockoutTestCore(t, true)
			u := tc.user(clock)
			got, ok := c.LoginLockoutStatusFor(u)
			require.True(t, ok)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, c.loginLocked(u), got.Locked)
		})
	}

	t.Run("stored lock: time left", func(t *testing.T) {
		t.Parallel()
		c, _, clock := newLockoutTestCore(t, true)
		u := &models.User{ID: 1, LoginLockedUntil: at(clock, 90*time.Second), LoginLockoutCount: 1}
		got, ok := c.LoginLockoutStatusFor(u)
		require.True(t, ok)
		assert.True(t, got.Locked)
		require.NotNil(t, got.LockedUntil)
		assert.Equal(t, *u.LoginLockedUntil, *got.LockedUntil)
		assert.Equal(t, 90*time.Second, got.RetryAfter)
		assert.True(t, c.loginLocked(u))
	})

	// The lockout columns could not be written: the failures were counted in memory
	// (auth_budget.go) and the status counts them too, as loginLocked does.
	t.Run("failures counted in memory", func(t *testing.T) {
		t.Parallel()
		c, _, _ := newLockoutTestCore(t, true)
		u := &models.User{ID: 1}
		uid := u.ID
		fail := func() {
			c.budgetRecordFallback(context.Background(), c.accountBudget(), accountBudgetKey(uid), &uid, errors.New("lockout columns unwritable"))
		}
		fail()
		got, ok := c.LoginLockoutStatusFor(u)
		require.True(t, ok)
		assert.False(t, got.Locked)
		assert.Equal(t, min(2, c.fallbackLimit(c.accountBudget())-1), got.AttemptsRemaining)
		assert.Equal(t, c.loginLocked(u), got.Locked)

		for range 3 {
			fail()
		}
		got, ok = c.LoginLockoutStatusFor(u)
		require.True(t, ok)
		assert.True(t, got.Locked)
		assert.Nil(t, got.LockedUntil, "no stored lock to name")
		assert.Equal(t, 15*time.Minute, got.RetryAfter, "the whole window, an upper bound")
		assert.True(t, c.loginLocked(u))
	})
}
