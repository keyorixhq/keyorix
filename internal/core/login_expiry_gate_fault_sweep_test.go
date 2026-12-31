package core

// login_expiry_gate_fault_sweep_test.go — LOGIN-SWEEP-HITS-1 item 3. The
// faultops login sweep never reaches the password-expiry gate: its world has no
// password max age, and the op catalog holds one op per route key, so an
// "expired password" variant of POST /auth/login needs a catalog change (the
// same one LOCKOUT-FAULTOPS-1 needs for its lockout-on op; listed in the session
// report). The handler test TestLogin_PasswordExpiryGateFaultCostsTheSameAsAWrongPassword
// covers one of the gate's calls (SetAccountStateIfMatches, error and panic).
// This test sweeps all of them.
//
// The gate's calls are not listed by hand. They are what an expired-password
// login calls that an unexpired one does not, taken from the two call traces,
// so a new storage call in the gate is swept without editing this file. Every
// one is faulted with every kind (error, panic, effect-then-error) at
// MaxAttempts-1, with the correct password. Each outcome must be one of:
//
//   - refused as a post-verdict fault (ErrLoginPostVerdict, so the transport
//     answers it like a wrong password), with exactly the lockout cost of a wrong
//     password and no session;
//   - delivered, with the account left in password_reset_required. A login
//     delivered while the account stayed active would be the gate failing open:
//     an expired password getting a full session.
//
// Calls before the gate (the username lookup) come before the password was
// compared and are not counted by design; calls after it (the lock recheck and
// the session mint) are covered by login_lockout_recheck_fault_parity_test.go
// and login_lockout_post_verdict_parity_test.go.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// lockoutCoreFactory builds the newLockoutTestCore world on one backend:
// newLockoutTestCore itself (SQLite) or newLockoutTestCorePostgres.
type lockoutCoreFactory func(t *testing.T, enabled bool) (*KeyorixCore, *gorm.DB, *time.Time)

// newExpiryGateCoreOn is mk's world at MaxAttempts-1 of postVerdictParityPolicy,
// with a 1-day password max age and alice's password changed 30 days ago when
// expired is true.
func newExpiryGateCoreOn(t *testing.T, mk lockoutCoreFactory, expired bool) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	c, db, clock := mk(t, true)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	c.loginLockout = postVerdictParityPolicy
	if expired {
		p := DefaultPasswordPolicy()
		p.MaxAgeDays = 1
		c.SetPasswordPolicy(p)
	}
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).
		Update("password_changed_at", clock.Add(-30*24*time.Hour)).Error)
	putAtThresholdMinusOne(t, db, 1)
	return c, db
}

// traceCorrectLogin runs one unfaulted correct-password login and returns the
// storage calls it made, in order.
func traceCorrectLogin(t *testing.T, mk lockoutCoreFactory, expired bool) []faultstorage.CallRecord {
	t.Helper()
	c, _ := newExpiryGateCoreOn(t, mk, expired)
	fs := faultstorage.NewFaultyStorage(c.storage, nil)
	c.storage = fs
	_, _, _, err := c.LoginPending(context.Background(), &LoginRequest{Username: "alice", Password: lockoutTestPassword})
	require.NoError(t, err, "unfaulted correct login (expired=%v)", expired)
	return fs.Calls()
}

type gateCall struct {
	method string
	nth    int // occurrence of method within the whole login
}

// expiryGateCalls returns the calls the expiry gate adds to a correct login:
// the expired trace must be the unexpired one with one contiguous run inserted,
// and that run is the gate.
func expiryGateCalls(t *testing.T, mk lockoutCoreFactory) []gateCall {
	t.Helper()
	expired, plain := traceCorrectLogin(t, mk, true), traceCorrectLogin(t, mk, false)
	n := len(expired) - len(plain)
	require.Positive(t, n, "an expired password must add the gate's storage calls to the login")
	start := 0
	for start < len(plain) && expired[start].Method == plain[start].Method {
		start++
	}
	for i := start; i < len(plain); i++ {
		require.Equal(t, plain[i].Method, expired[i+n].Method,
			"the gate's calls must be one contiguous run; the traces differ after it at call %d", i+n+1)
	}
	seen := map[string]int{}
	var gate []gateCall
	for i, r := range expired[:start+n] {
		seen[r.Method]++
		if i >= start {
			gate = append(gate, gateCall{method: r.Method, nth: seen[r.Method]})
		}
	}
	methods := make([]string, 0, len(gate))
	for _, g := range gate {
		methods = append(methods, g.method)
	}
	require.True(t, slices.ContainsFunc(methods, func(m string) bool { return strings.HasPrefix(m, "SetAccountState") }),
		"the derived run must contain the gate's state write: %v", methods)
	return gate
}

func TestLogin_ExpiryGateEveryStorageFaultIsDeniedLikeAWrongPasswordOrHolds(t *testing.T) {
	t.Parallel()
	expiryGateEveryStorageFault(t, newLockoutTestCore)
}

// TestLogin_ExpiryGateEveryStorageFaultIsDeniedLikeAWrongPasswordOrHolds_Postgres
// is the same sweep over a migrated Postgres database (skipped without
// KEYORIX_TEST_PG_DSN): the faults go through the same storage wrapper, over the
// production dialect, so the gate's transaction shape is the one that runs there.
func TestLogin_ExpiryGateEveryStorageFaultIsDeniedLikeAWrongPasswordOrHolds_Postgres(t *testing.T) {
	pgTestDSN(t)
	t.Parallel()
	expiryGateEveryStorageFault(t, newLockoutTestCorePostgres)
}

func expiryGateEveryStorageFault(t *testing.T, mk lockoutCoreFactory) {
	t.Helper()
	cc, cdb := newExpiryGateCoreOn(t, mk, true)
	require.Error(t, login(cc, "wrong-password"))
	control := readLockoutState(t, cdb, 1)

	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, g := range expiryGateCalls(t, mk) {
		for _, kind := range kinds {
			name := fmt.Sprintf("%s#%d/%s", g.method, g.nth, kind)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				pc, pdb := newExpiryGateCoreOn(t, mk, true)
				fs := faultstorage.NewFaultyStorage(pc.storage, &faultstorage.FaultSpec{
					Method: g.method, NthCall: g.nth, Kind: kind, Err: errors.New("injected: " + name),
				})
				pc.storage = fs
				_, _, _, perr := pc.LoginPending(context.Background(), &LoginRequest{Username: "alice", Password: lockoutTestPassword})
				require.True(t, fs.Fired(), "%s must have fired", name)

				var u models.User
				require.NoError(t, pdb.First(&u, 1).Error)
				if perr == nil {
					assert.Equal(t, AccountPasswordResetRequired, NormalizeAccountState(u.AccountState),
						"%s: the login was delivered but the account is not password_reset_required -- the expiry gate failed open", name)
					return
				}
				require.ErrorIs(t, perr, ErrLoginPostVerdict,
					"%s: the password matched, so a refusal must be post-verdict (answered like a wrong password, audited auth.login_error)", name)
				requireSameLockoutCost(t, control, readLockoutState(t, pdb, 1), name)
				var sessions int64
				require.NoError(t, pdb.Model(&models.Session{}).Count(&sessions).Error)
				assert.Zero(t, sessions, "%s: a refused login must leave no session", name)
			})
		}
	}
}
