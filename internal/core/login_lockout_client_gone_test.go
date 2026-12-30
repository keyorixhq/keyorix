package core

// login_lockout_client_gone_test.go — PASSKEY-UNDO-TAILS-1 item 2. A guesser
// drops the connection after every wrong password, while bcrypt runs: the
// request context is cancelled before recordFailedLogin. The failure must
// still be counted in the users row, so MaxAttempts such guesses lock the
// account on every replica. On the request context the write failed and the
// count went to this replica's in-memory fallback only. SQLite and Postgres.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestRecordFailedLogin_ClientGoneAfterEachGuessStillLocks(t *testing.T) {
	currentPasswordBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		base := c.storage
		for i := range postVerdictParityPolicy.MaxAttempts {
			ctx, cancel := context.WithCancel(context.Background())
			c.storage = hooked(base, &storeHooks{
				GetUserByUsername: func(next storage.Storage, ctx context.Context, username string) (*models.User, error) {
					u, err := next.GetUserByUsername(ctx, username)
					cancel() // the client goes away while the password is compared
					return u, err
				},
			})
			_, err := c.VerifyPasswordCredentials(ctx, "alice", "wrong-guess")
			c.storage = base
			cancel()
			require.Error(t, err, "guess %d", i+1)
		}

		state := readLockoutState(t, db, 1)
		assert.True(t, state.Locked, "MaxAttempts guesses whose clients went away must lock the stored account")
		assert.Equal(t, 1, state.LockoutCount)
		b := c.accountBudget()
		assert.Zero(t, c.authBudgetFallback(b).count(accountBudgetKey(1), c.now().Add(-b.window), true),
			"no guess may fall back to the in-memory count, which other replicas never see")
	})
}
