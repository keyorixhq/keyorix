package coretests

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/coretests/kit"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// RecordLoginAttemptRelay keys IPv6 by the /64 like the live path
// (addrbudget.Key), and accepts the /64 form a downstream server's own budget
// key has: relayed attempts from two addresses of one /64, and from the /64
// itself, fill one login budget. Before the fix the /64 form was refused as
// not an IP (ErrInvalidLoginAttemptKey).
func TestRecordLoginAttemptRelay_OneBudgetPerSlash64(t *testing.T) {
	ctx := context.Background()
	c := core.NewKeyorixCore(kit.MigratedSQLite(t, sqlite.Open(":memory:")))
	now := c.EffectiveNow()
	keys := []string{"2001:db8:1:2::1", "[2001:db8:1:2:ffff::9]:443", "2001:db8:1:2::/64"}
	for i := range core.LoginMaxAttempts {
		k := keys[i%len(keys)]
		require.False(t, c.IsLoginRateLimited(ctx, "2001:db8:1:2::77"), "limited after %d relayed attempt(s)", i)
		require.NoError(t, c.RecordLoginAttemptRelay(ctx, k, now), "relay key %q", k)
	}
	assert.True(t, c.IsLoginRateLimited(ctx, "2001:db8:1:2::77"), "the relayed attempts did not fill the /64's one budget")
	assert.False(t, c.IsLoginRateLimited(ctx, "2001:db8:1:3::1"), "a neighbouring /64 has its own budget")

	// The prefixed budgets take the /64 form too.
	require.NoError(t, c.RecordLoginAttemptRelay(ctx, "sso:2001:db8:1:2::/64", now))
	require.NoError(t, c.RecordLoginAttemptRelay(ctx, "pwreset:2001:db8:1:2::/64", now))
}

// Only the exact form the budget key has is accepted: an IPv6 /64. Any other
// prefix length, an IPv4 network or an IPv4-mapped /64 is not a budget key.
func TestRecordLoginAttemptRelay_OtherNetworksRefused(t *testing.T) {
	ctx := context.Background()
	c := core.NewKeyorixCore(kit.MigratedSQLite(t, sqlite.Open(":memory:")))
	now := c.EffectiveNow()
	for _, k := range []string{"2001:db8::/48", "2001:db8::/128", "10.0.0.0/24", "10.0.0.1/32", "::ffff:10.0.0.1/64", "/64", "pwreset:2001:db8::/63", "2001:db8::/64/64"} {
		assert.ErrorIs(t, c.RecordLoginAttemptRelay(ctx, k, now), core.ErrInvalidLoginAttemptKey, "relay key %q", k)
	}
}
