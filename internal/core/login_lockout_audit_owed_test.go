package core

// login_lockout_audit_owed_test.go — AUDIT-FAILCLOSED-LOGIN-1 item 1 (#4718): the
// failed-login auto lock is a protective action, so it takes effect when its
// account.locked row cannot be written, and that row is owed (a pending_audit_events
// record committed with the lock). The login response is the same whether or not the
// audit log accepted the row, so a refused row is never a credential or lockout
// signal.
//
// Red on main: recordFailedLogin committed the lock and then wrote account.locked
// through c.storage with the result discarded, so the outage leg found no row and no
// pending record (the row was lost silently).
//
// SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
	"github.com/keyorixhq/keyorix/internal/kdfmeter"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"golang.org/x/crypto/bcrypt"
)

const lockOwedUserPassword = "UserPass123!xyz-long-enough"

// lockOwedAttempts drives MaxAttempts wrong passwords and then the correct one
// against username, returning every error text in order.
func lockOwedAttempts(t *testing.T, c *KeyorixCore, username string, n int) []string {
	t.Helper()
	var got []string
	for range n {
		_, err := c.VerifyPasswordCredentials(context.Background(), username, "wrong-password-xyz")
		require.Error(t, err)
		got = append(got, err.Error())
	}
	_, err := c.VerifyPasswordCredentials(context.Background(), username, lockOwedUserPassword)
	require.Error(t, err, "the account must be locked: the correct password is refused")
	return append(got, err.Error())
}

func TestRecordFailedLogin_LockTakesEffectAndRowIsOwedWhenAuditRefuses(t *testing.T) {
	run := func(t *testing.T, w *govWorld) {
		const maxAttempts = 2
		w.c.SetLoginLockoutPolicy(LoginLockoutPolicy{Enabled: true, MaxAttempts: maxAttempts, Window: time.Hour, BaseCooldown: time.Minute, MaxCooldown: time.Hour})

		locked := func(uid uint) bool {
			var u models.User
			require.NoError(t, w.f.dbA.First(&u, uid).Error)
			return u.LoginLockedUntil != nil && u.LoginLockedUntil.After(time.Now())
		}

		ok := w.f.user("lockowed-ok", "")
		rowsBefore := w.rows(EventAccountLocked)
		okErrs := lockOwedAttempts(t, w.c, "lockowed-ok", maxAttempts)
		require.True(t, locked(ok.ID), "precondition: the lock must commit")
		require.EqualValues(t, 1, w.rows(EventAccountLocked)-rowsBefore, "the lock's account.locked row must exist when the call returns")
		require.Zero(t, w.pending(EventAccountLocked), "a written row owes nothing")

		down := w.f.user("lockowed-down", "")
		rowsBefore, pendingBefore := w.rows(EventAccountLocked), w.pending(EventAccountLocked)
		w.outage.arm(EventAccountLocked)
		downErrs := lockOwedAttempts(t, w.c, "lockowed-down", maxAttempts)
		fired := w.outage.fired()
		w.outage.arm("")
		require.Positive(t, fired, "recordFailedLogin never appended account.locked")
		require.True(t, locked(down.ID), "the lock is protective: it takes effect although its audit row was refused")
		require.Equal(t, rowsBefore, w.rows(EventAccountLocked), "the refused row must not exist")
		require.EqualValues(t, 1, w.pending(EventAccountLocked)-pendingBefore,
			"the refused account.locked row must be owed: a pending_audit_events record committed with the lock")

		// No oracle: every response (each wrong password, then the locked refusal of
		// the correct one) is identical whether or not the audit log took the row.
		require.Equal(t, okErrs, downErrs, "the login responses must not depend on the audit log")

		// The owed row is written once the audit log accepts writes again.
		_, err := w.c.BackfillPendingAuditEvents(w.ctx)
		require.NoError(t, err)
		require.Zero(t, w.pending(EventAccountLocked)-pendingBefore, "the backfill must claim the owed record")
		require.EqualValues(t, 1, w.rows(EventAccountLocked)-rowsBefore, "the backfill must write the owed account.locked row")

		v, err := w.c.Storage().VerifyAuditChain(context.Background(), nil)
		require.NoError(t, err)
		require.True(t, v.Valid, "the audit chain must verify: %s", v.Reason)
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { run(t, newGovWorld(t, newCTAReview(t))) })
}

// TestKDFEnumerationOracle_LockTripUnderAuditOutageKeepsParity is the
// FuzzKDFEnumerationOracle meter (KDF compares and DB round-trips per
// account-existence class) with a lockout that trips on the first wrong password, run
// once with a working audit log and once with account.locked refused. In both runs
// every class spends exactly one KDF compare, every balanced class costs the absent
// baseline's DB round-trips, and every class answers the same error in both runs: the
// owed lock row adds work only to the class that already writes lockout state (an
// existing account with a wrong password), whether the audit log is up or down.
// Every call settles its owed row before it returns, so nothing is still writing when
// the next Measure starts (no drain is needed).
func TestKDFEnumerationOracle_LockTripUnderAuditOutageKeepsParity(t *testing.T) {
	SetBcryptCostForTesting(bcrypt.MinCost)
	kdf := resguard.NewKDFMeter()
	prevObs := kdf.Install()
	t.Cleanup(func() { kdfmeter.SetObserver(prevObs) })

	for _, w := range fuzzworld.Worlds(t, "kdf1lock", ":memory:", 1) {
		t.Run(string(w.Backend), func(t *testing.T) {
			dbm := resguard.NewDBMeter()
			require.NoError(t, dbm.Install(w.DB))
			probe := resguard.New(t, resguard.Options{DB: dbm, KDF: kdf})
			o := &auditOutage{}
			c := NewKeyorixCore(failAuditTxStorage(store.NewLocalStorage(w.DB), o))
			c.SetLoginLockoutPolicy(LoginLockoutPolicy{Enabled: true, MaxAttempts: 1, Window: time.Hour, BaseCooldown: time.Minute, MaxCooldown: time.Hour})

			measure := func(outage bool) (map[string]resguard.Cost, map[string]string) {
				seedKDFEnumWorld(t, w)
				require.NoError(t, w.Reset([]string{"pending_audit_events"}))
				if outage {
					o.arm(EventAccountLocked)
					defer o.arm("")
				}
				costs, answers := map[string]resguard.Cost{}, map[string]string{}
				for _, cl := range kdfEnumClasses("ghost-lock") {
					pw := "guess-123"
					if cl.correctPW {
						pw = kdfEnumKnownPassword
					}
					var err error
					costs[cl.name] = probe.Measure(len(pw), func() {
						_, err = c.VerifyPasswordCredentials(context.Background(), cl.username, pw)
					})
					answers[cl.name] = errText(err)
				}
				if outage {
					require.Positive(t, o.fired(), "the known_wrong class must have tripped the lock and tried its row")
				}
				var alice models.User
				require.NoError(t, w.DB.First(&alice, 1).Error)
				require.NotNil(t, alice.LoginLockedUntil, "known_wrong must lock alice (outage=%v)", outage)
				return costs, answers
			}

			upCosts, upAnswers := measure(false)
			downCosts, downAnswers := measure(true)
			require.Equal(t, upAnswers, downAnswers, "every class must answer the same whether or not the audit log took the lock row")
			for leg, costs := range map[string]map[string]resguard.Cost{"audit-up": upCosts, "audit-down": downCosts} {
				require.NoError(t, checkKDFParity(costs), "[%s] KDF parity", leg)
				base := costs["absent_wrong"].DBQueries
				for _, cl := range kdfEnumClasses("ghost-lock") {
					if cl.balancedDB {
						require.Equal(t, base, costs[cl.name].DBQueries, "[%s] class %q DB round-trips differ from the absent baseline (username-existence oracle)", leg, cl.name)
					}
				}
				t.Logf("[%s] absent=%d known_wrong(trips the lock)=%d", leg, base, costs["known_wrong"].DBQueries)
			}
		})
	}
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// TestRecordFailedLogin_PanicReleasesTheShard: a panic inside the lockout transaction
// must not leave the account's loginFailureMu shard held. The shard also serialises
// recheckLoginLockFailClosed, so a leaked lock would hang every later login (failed or
// successful) of every account in that shard until restart. Found by the
// AUDIT-FAILCLOSED-LOGIN-1 review of the owed-lock change. Since
// LOGIN-LOCK-PANIC-1 the panic no longer reaches the caller: it is recovered under
// the shard, reported as ErrLoginWritePanicked and the failure is counted in memory.
func TestRecordFailedLogin_PanicReleasesTheShard(t *testing.T) {
	t.Parallel()
	c, _, _ := newLockoutTestCore(t, true)
	base := c.storage
	fired := false
	c.storage = hooked(base, &storeHooks{
		WrapTx: true,
		LockUserForUpdate: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
			if !fired {
				fired = true
				panic("injected: LockUserForUpdate")
			}
			return next.LockUserForUpdate(ctx, id)
		},
	})
	user := &models.User{ID: 1}
	var reported error
	require.NotPanics(t, func() { reported = c.recordFailedLoginReporting(context.Background(), user) })
	require.ErrorIs(t, reported, ErrLoginWritePanicked)
	require.True(t, fired)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.recordFailedLogin(context.Background(), user)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the second failed login never finished: the panic left the account's lockout shard locked")
	}
}
