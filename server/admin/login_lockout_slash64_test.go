package admin

// login_lockout_slash64_test.go -- AUTH-BUDGET-EXACT-1 (F3): the login budget
// counts an IPv6 client by its /64, so clear-login-lockout --ip with any address
// of that /64 must clear exactly the rows the handlers count, and leave another
// /64 alone.

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

func TestClearLoginLockout_IPv6ClearsTheSlash64Budget(t *testing.T) {
	db, st := newClearLockoutTestDB(t)
	ctx := context.Background()
	c := core.NewKeyorixCore(st)
	for i := range core.LoginMaxAttempts {
		c.RecordFailedLogin(ctx, fmt.Sprintf("2001:db8:9:1::%x", i+1))
	}
	c.RecordFailedLogin(ctx, "2001:db8:9:2::1")
	require.True(t, c.IsLoginRateLimited(ctx, "2001:db8:9:1::ffff"), "setup: the /64 must start over budget")

	summary, err := performClearLoginLockout(ctx, db, st, "[2001:db8:9:1::abc]:443", "")
	require.NoError(t, err)
	assert.Contains(t, summary, "cleared 10 counted login attempt(s) for IP 2001:db8:9:1::abc (counted under 2001:db8:9:1::/64)")
	assert.False(t, c.IsLoginRateLimited(ctx, "2001:db8:9:1::1"), "the cleared /64 must be able to log in again")
	assert.EqualValues(t, 1, countAttempts(t, db, "2001:db8:9:2::/64"), "another /64 must not be touched")
}
