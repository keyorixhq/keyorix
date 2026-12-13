// account_current_password_concurrency_test.go — AUTH-PW-BUDGET under load: a
// stolen session firing many wrong current passwords at once on POST
// /auth/change-password or PUT /auth/profile (email change) must not get more out
// of the per-account budget than the same burst at /auth/login does
// (TestConcurrency_LoginLockout_NoLostIncrements). verifyCurrentPassword feeds
// recordFailedLogin; these tests assert the account ends locked exactly once
// (lockout count 1, one account.locked event) and that the locked account refuses
// the right password. On the production DSN shape they also assert that no failure
// was diverted to the in-memory fallback.
//
// What each variant proves, and what it does not. recordFailedLogin's
// read-increment-write is serialised by two layers on SQLite: the user's
// loginFailureLock shard mutex, and the writer lock the production DSN's
// _txlock=immediate takes at BEGIN (Postgres has FOR UPDATE instead). Measured by
// replacing the shard mutex with a fresh mutex per call in a scratch copy:
//
//   - TestCurrentPassword_ConcurrentWrongGuessesLockExactlyOnce runs on the
//     production DSN shape (_txlock=immediate). It stays green with the shard mutex
//     removed (10 of 10 runs), so it guards the end-to-end budget on the shape SQLite
//     deployments run and does NOT prove the mutex.
//   - TestCurrentPassword_ConcurrentWrongGuessesLockExactlyOnce_DeferredTx drops
//     _txlock=immediate (SQLite's default deferred BEGIN, no writer lock up front).
//     It proves the lockout count, the single lock event and the refusal under that
//     shape. It does not assert an empty fallback: a commit outside the shard mutex
//     (an audit insert, say) can leave a deferred transaction's read snapshot stale,
//     and its write then gets SQLITE_BUSY at once (busy_timeout does not apply), so
//     a failure lands in the in-memory fallback (auth_budget.go) even with the mutex
//     in place. It is therefore not a detector for the mutex, and it does not model
//     Postgres or a second replica.
//   - TestRecordFailedLogin_SerialisedByShardMutex is the detector for the mutex:
//     with the user's shard held by the test, a wrong guess must not return until
//     the shard is released. Without the mutex the call returns at once.
package core

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// newConcurrentCurrentPasswordCore is newCurrentPasswordCore on a file-backed
// SQLite database with several connections, so the attackers really overlap in
// storage instead of queueing on one ":memory:" connection. txlockImmediate
// selects the production DSN shape (BEGIN IMMEDIATE, which already serialises
// writers); false leaves SQLite's default deferred BEGIN so only the core's own
// loginFailureLock shard mutex serialises recordFailedLogin.
func newConcurrentCurrentPasswordCore(t *testing.T, txlockImmediate bool) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	require.NoError(t, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))
	dsn := "file:" + sqlitetest.FactoryPath(t, "curpw") + "?_busy_timeout=10000&_journal_mode=WAL"
	if txlockImmediate {
		dsn += "&_txlock=immediate"
	}
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, kxstorage.MigrateExisting(db))
	hash, err := bcrypt.GenerateFromPassword([]byte(curPwOld), bcrypt.MinCost) // MinCost: keep the race tight
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.User{ID: 1, Username: "alice", UsernameFolded: "alice",
		Email: "alice@old.example", EmailFolded: "alice@old.example",
		PasswordHash: string(hash), AccountState: AccountActive, IsActive: true}).Error)
	c := NewKeyorixCore(store.NewLocalStorage(db))
	c.SetLoginLockoutPolicy(postVerdictParityPolicy) // 3 attempts / 1h window
	return c, db
}

// Many concurrent wrong current passwords lock the account exactly once, audit
// the lock once, and the lock then refuses the right password on the endpoint
// with nothing changed. Run with -race. On the production DSN shape; see the
// file header for what that does and does not prove.
func TestCurrentPassword_ConcurrentWrongGuessesLockExactlyOnce(t *testing.T) {
	t.Parallel()
	assertConcurrentWrongGuessesLockExactlyOnce(t, true)
}

// The same burst with _txlock=immediate dropped, so SQLite takes no writer lock at
// BEGIN. Proves the lockout count, the single lock event and the refusal on that
// shape; the shard mutex itself is proven by
// TestRecordFailedLogin_SerialisedByShardMutex (see the file header).
func TestCurrentPassword_ConcurrentWrongGuessesLockExactlyOnce_DeferredTx(t *testing.T) {
	t.Parallel()
	assertConcurrentWrongGuessesLockExactlyOnce(t, false)
}

func assertConcurrentWrongGuessesLockExactlyOnce(t *testing.T, txlockImmediate bool) {
	t.Helper()
	for _, op := range currentPasswordOps {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			c, db := newConcurrentCurrentPasswordCore(t, txlockImmediate)

			const attackers = 30 // ten times the threshold
			start := make(chan struct{})
			errs := make(chan error, attackers)
			var wg sync.WaitGroup
			for range attackers {
				wg.Go(func() {
					<-start
					errs <- op.call(c, "wrong-guess")
				})
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				require.ErrorIs(t, err, ErrIncorrectCurrentPassword, "every wrong guess is refused like a wrong password")
			}

			var u models.User
			require.NoError(t, db.First(&u, 1).Error)
			require.NotNil(t, u.LoginLockedUntil, "a burst past the threshold must lock the account")
			assert.True(t, time.Now().Before(*u.LoginLockedUntil), "the lock must still be active")
			assert.Equal(t, 1, u.LoginLockoutCount, "one burst locks exactly once (no lost increment, no re-trip of the backoff)")
			assert.Equal(t, 0, u.FailedLoginAttempts, "the window counter resets when the lock trips")

			if txlockImmediate {
				assert.Zero(t, c.authBudgetFallback(accountLockoutBudget).size(),
					"every failure must be written to the account's lockout columns: a deferred write that lost the race and fell back to memory means nothing serialised the writers")
			}
			// No fallback assertion on the deferred shape: a stale snapshot can send a
			// failure to the in-memory fallback even with the shard mutex held (file
			// header), and the fallback's size counts keys, not attempts.

			var lockEvents int64
			require.NoError(t, db.Model(&models.AuditEvent{}).
				Where("event_type = ?", EventAccountLocked).Count(&lockEvents).Error)
			assert.Equal(t, int64(1), lockEvents, "the lockout is audited exactly once")

			require.ErrorIs(t, op.call(c, curPwOld), ErrIncorrectCurrentPassword, "the locked account refuses the right password too")
			assert.False(t, op.changed(t, db), "nothing may change while the account is locked")
		})
	}
}

// recordFailedLogin holds the user's loginFailureLock shard across the
// failed-login counter transaction. With the shard held by the test, a wrong guess
// must stay blocked; once released it is refused and counted exactly once. Without
// the mutex the call would return in milliseconds and this goes red. Deterministic
// in the safe direction: a slow machine can only keep the call blocked longer.
func TestRecordFailedLogin_SerialisedByShardMutex(t *testing.T) {
	t.Parallel()
	for _, op := range currentPasswordOps {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			c, db := newConcurrentCurrentPasswordCore(t, false)

			mu := c.loginFailureLock(1)
			mu.Lock()
			locked := true
			defer func() {
				if locked {
					mu.Unlock()
				}
			}()

			done := make(chan error, 1)
			go func() { done <- op.call(c, "wrong-guess") }()

			select {
			case err := <-done:
				t.Fatalf("a wrong guess returned (%v) while its user's loginFailureLock shard was held: recordFailedLogin is not serialised by the shard mutex", err)
			case <-time.After(300 * time.Millisecond):
			}

			mu.Unlock()
			locked = false
			select {
			case err := <-done:
				require.ErrorIs(t, err, ErrIncorrectCurrentPassword, "the wrong guess is refused once the shard is free")
			case <-time.After(30 * time.Second):
				t.Fatal("the wrong guess did not return after the shard was released")
			}

			var u models.User
			require.NoError(t, db.First(&u, 1).Error)
			assert.Equal(t, 1, u.FailedLoginAttempts, "the failure is written to the account's lockout columns exactly once")
			assert.Zero(t, c.authBudgetFallback(accountLockoutBudget).size(), "an uncontended failure is not diverted to the in-memory fallback")
		})
	}
}
