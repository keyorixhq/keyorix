// account_current_password_lockout_backends_test.go — AUTH-PW-BUDGET on both
// backends, with a second account: the current-password lockout
// (account_current_password_lockout_test.go, SQLite only) is per account and is
// stored in the users row, so it must hold on Postgres too, and locking alice must
// leave bob's counter and his own password change untouched.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// currentPasswordBackends runs fn on the SQLite core of newCurrentPasswordCore and
// on a migrated Postgres database (skipped when KEYORIX_TEST_PG_DSN is unset), each
// with alice (ID 1) and bob (ID 2), both without a second factor, same password.
func currentPasswordBackends(t *testing.T, fn func(t *testing.T, c *KeyorixCore, db *gorm.DB)) {
	addBob := func(t *testing.T, db *gorm.DB) {
		hash, err := bcrypt.GenerateFromPassword([]byte(curPwOld), int(bcryptCost.Load()))
		require.NoError(t, err)
		require.NoError(t, db.Create(&models.User{ID: 2, Username: "bob", UsernameFolded: "bob",
			Email: "bob@old.example", EmailFolded: "bob@old.example",
			PasswordHash: string(hash), AccountState: AccountActive, IsActive: true}).Error)
	}
	t.Run("sqlite", func(t *testing.T) {
		c, db := newCurrentPasswordCore(t)
		addBob(t, db)
		fn(t, c, db)
	})
	t.Run("postgres", func(t *testing.T) {
		db := pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t)))
		hash, err := bcrypt.GenerateFromPassword([]byte(curPwOld), int(bcryptCost.Load()))
		require.NoError(t, err)
		require.NoError(t, db.Create(&models.User{ID: 1, Username: "alice", UsernameFolded: "alice",
			Email: "alice@old.example", EmailFolded: "alice@old.example",
			PasswordHash: string(hash), AccountState: AccountActive, IsActive: true}).Error)
		addBob(t, db)
		c := NewKeyorixCore(store.NewLocalStorage(db))
		c.SetLoginLockoutPolicy(postVerdictParityPolicy) // 3 attempts / 1h window
		fn(t, c, db)
	})
}

// MaxAttempts wrong current passwords lock alice; her right password is then
// refused on the endpoint and on login; bob is untouched and can still change his
// password and log in.
func TestCurrentPassword_LockIsPerAccountOnBothBackends(t *testing.T) {
	for _, op := range currentPasswordOps {
		t.Run(op.name, func(t *testing.T) {
			currentPasswordBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
				ctx := context.Background()
				for i := range postVerdictParityPolicy.MaxAttempts {
					require.ErrorIs(t, op.call(c, "wrong-guess"), ErrIncorrectCurrentPassword, "guess %d", i+1)
				}
				require.True(t, readLockoutState(t, db, 1).Locked, "MaxAttempts wrong current passwords must lock alice")

				require.ErrorIs(t, op.call(c, curPwOld), ErrIncorrectCurrentPassword,
					"the right password after the budget is refused, answered like a wrong one")
				assert.False(t, op.changed(t, db), "nothing may change while alice is locked")
				_, _, lerr := c.Login(ctx, &LoginRequest{Username: "alice", Password: curPwOld})
				require.Error(t, lerr, "the lock is the login's lock")

				assert.Equal(t, lockoutState{}, readLockoutState(t, db, 2), "alice's guesses must not touch bob's counter")
				_, _, lerr = c.Login(ctx, &LoginRequest{Username: "bob", Password: curPwOld})
				require.NoError(t, lerr, "bob still logs in")
				require.NoError(t, c.ChangePassword(ctx, 2, curPwOld, curPwNew, ""), "bob still changes his password")
				assert.True(t, readLockoutState(t, db, 1).Locked, "bob's success must not clear alice's lock")
			})
		})
	}
}
