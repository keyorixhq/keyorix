// auth_budget_slash64_test.go — AUTH-BUDGET-EXACT-1 (F3): every per-address
// authentication budget counts an IPv6 client by its /64 and an IPv4-mapped
// IPv6 address as its IPv4 address. Before, each IPv6 address had its own
// budget, so a client owning a /64 (the normal allocation) had none in effect.
// The audit event about a budget still names the full client address.
package core

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// budgetBackends runs fn against a core on a file SQLite database and on a
// migrated PostgreSQL database (skipped without KEYORIX_TEST_PG_DSN).
func budgetBackends(t *testing.T, fn func(t *testing.T, c *KeyorixCore)) {
	t.Run("sqlite", func(t *testing.T) {
		dsn := "file:" + filepath.Join(t.TempDir(), "budget.db") + "?_busy_timeout=10000&_journal_mode=WAL&_txlock=immediate"
		db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, db.AutoMigrate(&models.LoginAttempt{}, &models.AuditEvent{}))
		fn(t, NewKeyorixCore(store.NewLocalStorage(db)))
	})
	t.Run("postgres", func(t *testing.T) {
		db := pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t)))
		fn(t, NewKeyorixCore(store.NewLocalStorage(db)))
	})
}

func TestAuthBudgets_IPv6CountsBySlash64(t *testing.T) {
	budgetBackends(t, func(t *testing.T, c *KeyorixCore) {
		ctx := context.Background()
		addr := func(i int) string { return fmt.Sprintf("2001:db8:5:6:%x::%x", i, i+1) }

		// Login: LoginMaxAttempts failures, each from a different address of
		// one /64, spend the budget of every address in it.
		for i := range LoginMaxAttempts {
			c.RecordFailedLogin(ctx, addr(i))
		}
		assert.True(t, c.IsLoginRateLimited(ctx, "2001:db8:5:6:ffff::1"), "one /64 is one login budget")
		assert.True(t, c.IsLoginRateLimited(ctx, "[2001:db8:5:6::abcd]:443"))
		assert.False(t, c.IsLoginRateLimited(ctx, "2001:db8:5:7::1"), "the neighbouring /64 has its own budget")

		// Password reset and SSO begin: the same keying.
		for i := range PasswordResetMaxAttempts {
			c.RecordPasswordResetAttempt(ctx, addr(100+i))
		}
		assert.True(t, c.IsPasswordResetRateLimited(ctx, "2001:db8:5:6::77"))
		for i := range SSOBeginMaxAttempts {
			c.RecordSSOBeginAttempt(ctx, addr(200+i))
		}
		assert.True(t, c.IsSSOBeginRateLimited(ctx, "2001:db8:5:6::78"))

		// IPv4 is unchanged; the IPv4-mapped form is the same client.
		for range LoginMaxAttempts - 1 {
			c.RecordFailedLogin(ctx, "::ffff:192.0.2.55")
		}
		assert.False(t, c.IsLoginRateLimited(ctx, "192.0.2.55"))
		c.RecordFailedLogin(ctx, "192.0.2.55")
		assert.True(t, c.IsLoginRateLimited(ctx, "::ffff:192.0.2.55"), "IPv4-mapped and IPv4 share one budget")
		assert.False(t, c.IsLoginRateLimited(ctx, "192.0.2.56"), "IPv4 is still keyed per address")
	})
}

// The fallback audit event (the only audit write on the budget path) names
// the full client address, not the /64 it is counted under.
func TestAuthBudgets_FallbackAuditKeepsFullAddress(t *testing.T) {
	c, stub, db, _ := newFallbackCore(t)
	ctx := context.Background()
	stub.down = true

	c.RecordFailedLogin(ctx, "[2001:db8:5:6:1:2:3:4]:5555")
	var ev models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", EventAuthRateLimitError).First(&ev).Error)
	assert.Equal(t, "2001:db8:5:6:1:2:3:4", ev.IPAddress)
}
