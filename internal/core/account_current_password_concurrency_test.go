// account_current_password_concurrency_test.go — AUTH-PW-BUDGET under load: a
// stolen session firing many wrong current passwords at once on POST
// /auth/change-password or PUT /auth/profile (email change) must not get more out
// of the per-account budget than the same burst at /auth/login does
// (TestConcurrency_LoginLockout_NoLostIncrements). verifyCurrentPassword feeds
// recordFailedLogin; these tests assert the account ends locked exactly once
// (lockout count 1, one account.locked event), that no failure was diverted to the
// in-memory fallback, and that the locked account refuses the right password.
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
//     _txlock=immediate (SQLite's default deferred BEGIN, no writer lock up front),
//     so the shard mutex is the only in-process serialisation. With the mutex removed
//     it went red in 7 of 10 runs, and only on its fallback assertion: SQLite refuses
//     the write of a transaction whose read snapshot went stale, so an increment is
//     never silently lost there; the loser's failure instead falls back to memory
//     (auth_budget.go). A lost increment in the stored count is therefore NOT what
//     this variant detects, and it is not a deterministic detector (3 of 10 runs
//     stayed green). It does not model Postgres or a second replica.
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

// The same burst with _txlock=immediate dropped, so the loginFailureLock shard
// mutex is the only thing serialising recordFailedLogin's read-increment-write:
// the variant that goes red when the mutex stops working.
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

			fallback := c.authBudgetFallback(accountLockoutBudget).size()
			if txlockImmediate {
				assert.Zero(t, fallback,
					"every failure must be written to the account's lockout columns: a deferred write that lost the race and fell back to memory means nothing serialised the writers")
			} else {
				// A deferred BEGIN that read before it wrote gets SQLITE_BUSY at once on a
				// stale snapshot (busy_timeout does not apply), so some of the attackers
				// legitimately land in the in-memory fallback. What this variant proves is
				// the lockout count, the single lock event and the refusal below, not that
				// every write reached the columns.
				assert.LessOrEqual(t, fallback, attackers, "the fallback can hold at most one entry per attacker")
			}

			var lockEvents int64
			require.NoError(t, db.Model(&models.AuditEvent{}).
				Where("event_type = ?", EventAccountLocked).Count(&lockEvents).Error)
			assert.Equal(t, int64(1), lockEvents, "the lockout is audited exactly once")

			require.ErrorIs(t, op.call(c, curPwOld), ErrIncorrectCurrentPassword, "the locked account refuses the right password too")
			assert.False(t, op.changed(t, db), "nothing may change while the account is locked")
		})
	}
}
