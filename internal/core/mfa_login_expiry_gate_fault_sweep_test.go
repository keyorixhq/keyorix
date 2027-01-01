package core

// mfa_login_expiry_gate_fault_sweep_test.go — LOGIN-GATE-SWEEP-TAILS-1 item 1.
// login_expiry_gate_fault_sweep_test.go sweeps the password-expiry gate of the
// password login only. VerifyMFALoginPending runs the same gate
// (enforcePasswordExpiryGate) after the second factor matched, for an account
// whose password is expired but whose state is still active, and had no sweep.
//
// Same method: one correct login is traced twice, with the password expired and
// not, and the gate's calls are the run the expired trace adds. Every call of
// the expired trace is then faulted with every kind (error, panic,
// effect-then-error), at MaxAttempts-1 failures, for both entries that complete
// this login: a TOTP code and a recovery code. Nothing is listed by hand, so a
// new storage call anywhere on the path is swept without editing this file.
//
// Outcomes, for every faulted call:
//
//   - a session is delivered only when the account is password_reset_required:
//     a session with the account still active means the gate failed open;
//   - a refusal leaves no session row;
//   - a refusal of a gate call is post-verdict (ErrLoginPostVerdict, answered like
//     a wrong code) at exactly the lockout cost of a wrong code of the same entry;
//   - a refusal of any other call is either that same post-verdict denial or the
//     pre-verdict "unavailable" hold, which costs nothing and releases the slot.
//
// Does NOT verify the HTTP status mapping (handlers tests) or the Postgres row
// locks (the fault is injected through the storage wrapper; the _Postgres twins
// run the same sweep over a migrated Postgres database, which runs the gate's
// statements on that dialect but not concurrent lock contention).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// mfaGateEntry is one way of completing the second factor.
type mfaGateEntry struct {
	name  string
	code  func(t *testing.T, secret string, recovery []string, at time.Time) string
	wrong string
}

var mfaGateEntries = []mfaGateEntry{
	{
		name: "totp",
		code: func(t *testing.T, secret string, _ []string, at time.Time) string {
			t.Helper()
			code, err := totp.GenerateCode(secret, at)
			require.NoError(t, err)
			return code
		},
		wrong: "000000",
	},
	{
		name:  "recovery-code",
		code:  func(_ *testing.T, _ string, recovery []string, _ time.Time) string { return recovery[0] },
		wrong: "AAAAAAAAAA",
	},
}

type mfaGateWorld struct {
	c         *KeyorixCore
	db        *gorm.DB
	challenge string
	code      string
	wrong     string
}

// newMFAGateWorld is an MFA-enabled alice at MaxAttempts-1 of
// postVerdictParityPolicy, with a pending challenge. When expired, the password
// policy has a 1-day max age and the password was changed 30 days ago; the
// account state stays active, so the gate (not the password step) is what moves
// it.
func newMFAGateWorld(t *testing.T, mk mfaCoreFactory, e mfaGateEntry, expired bool) *mfaGateWorld {
	t.Helper()
	c, db, fixed := mk(t)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	secret, recovery := activateMFAForTest(t, c, fixed)
	c.loginLockout = postVerdictParityPolicy
	if expired {
		p := DefaultPasswordPolicy()
		p.MaxAgeDays = 1
		c.SetPasswordPolicy(p)
	}
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).
		Update("password_changed_at", fixed.Add(-30*24*time.Hour)).Error)
	putAtThresholdMinusOne(t, db, 1)
	ch, err := c.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	return &mfaGateWorld{c: c, db: db, challenge: ch, code: e.code(t, secret, recovery, fixed), wrong: e.wrong}
}

// mfaGateOutcome is everything one attempt leaves that a test can observe.
type mfaGateOutcome struct {
	session  *models.Session
	err      error
	panicked any
	lockout  lockoutState
	state    string
	sessions int64
}

func (w *mfaGateWorld) attempt(t *testing.T, code string) mfaGateOutcome {
	t.Helper()
	var o mfaGateOutcome
	func() {
		defer func() { o.panicked = recover() }()
		o.session, _, _, _, o.err = w.c.VerifyMFALoginPending(context.Background(), w.challenge, code, "ua", "203.0.113.5")
	}()
	o.lockout = readLockoutState(t, w.db, 1)
	var u models.User
	require.NoError(t, w.db.First(&u, 1).Error)
	o.state = NormalizeAccountState(u.AccountState)
	require.NoError(t, w.db.Model(&models.Session{}).Count(&o.sessions).Error)
	return o
}

// mfaLoginCalls runs one unfaulted correct login and returns its storage calls.
func mfaLoginCalls(t *testing.T, mk mfaCoreFactory, e mfaGateEntry, expired bool) []faultstorage.CallRecord {
	t.Helper()
	w := newMFAGateWorld(t, mk, e, expired)
	fs := faultstorage.NewFaultyStorage(w.c.storage, nil)
	w.c.storage = fs
	o := w.attempt(t, w.code)
	require.Nil(t, o.panicked)
	require.NoError(t, o.err, "unfaulted correct login (%s, expired=%v)", e.name, expired)
	require.NotNil(t, o.session)
	return fs.Calls()
}

// mfaSweepCall is one call of the expired trace; gate marks the calls the
// expiry gate adds.
type mfaSweepCall struct {
	method string
	nth    int // occurrence of method within the whole login
	gate   bool
	pre    bool // before the gate: the code is still being judged (VerifyMFACredentials)
}

// mfaSweepCalls returns every call of the expired trace. The gate's run is what
// the expired trace has that the unexpired one does not: the two must differ by
// one contiguous insertion.
func mfaSweepCalls(t *testing.T, mk mfaCoreFactory, e mfaGateEntry) []mfaSweepCall {
	t.Helper()
	expired, plain := mfaLoginCalls(t, mk, e, true), mfaLoginCalls(t, mk, e, false)
	n := len(expired) - len(plain)
	require.Positive(t, n, "%s: an expired password must add the gate's storage calls to the MFA login", e.name)
	start := 0
	for start < len(plain) && expired[start].Method == plain[start].Method {
		start++
	}
	for i := start; i < len(plain); i++ {
		require.Equal(t, plain[i].Method, expired[i+n].Method,
			"%s: the gate's calls must be one contiguous run; the traces differ after it at call %d", e.name, i+n+1)
	}
	seen := map[string]int{}
	calls := make([]mfaSweepCall, 0, len(expired))
	var gateMethods []string
	for i, r := range expired {
		seen[r.Method]++
		inGate := i >= start && i < start+n
		calls = append(calls, mfaSweepCall{method: r.Method, nth: seen[r.Method], gate: inGate, pre: i < start})
		if inGate {
			gateMethods = append(gateMethods, r.Method)
		}
	}
	require.True(t, slices.ContainsFunc(gateMethods, func(m string) bool { return strings.HasPrefix(m, "SetAccountState") }),
		"%s: the derived run must contain the gate's state write: %v", e.name, gateMethods)
	return calls
}

func TestVerifyMFALogin_ExpiryGateEveryStorageFaultIsDeniedLikeAWrongCodeOrHolds(t *testing.T) {
	t.Parallel()
	mfaExpiryGateEveryStorageFault(t, newMFATestCore)
}

// The same sweep over a migrated Postgres database (skipped without
// KEYORIX_TEST_PG_DSN).
func TestVerifyMFALogin_ExpiryGateEveryStorageFaultIsDeniedLikeAWrongCodeOrHolds_Postgres(t *testing.T) {
	pgTestDSN(t)
	t.Parallel()
	mfaExpiryGateEveryStorageFault(t, newMFATestCorePostgresMigrated)
}

func mfaExpiryGateEveryStorageFault(t *testing.T, mk mfaCoreFactory) {
	t.Helper()

	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, e := range mfaGateEntries {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()

			cw := newMFAGateWorld(t, mk, e, true)
			start := readLockoutState(t, cw.db, 1)
			require.Equal(t, AccountActive, NormalizeAccountState(reloadUser(t, cw.db).AccountState))
			wrong := cw.attempt(t, cw.wrong)
			require.Error(t, wrong.err)
			require.Nil(t, wrong.panicked)
			control := wrong.lockout

			for _, g := range mfaSweepCalls(t, mk, e) {
				for _, kind := range kinds {
					name := fmt.Sprintf("%s#%d/%s", g.method, g.nth, kind)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						w := newMFAGateWorld(t, mk, e, true)
						fs := faultstorage.NewFaultyStorage(w.c.storage, &faultstorage.FaultSpec{
							Method: g.method, NthCall: g.nth, Kind: kind, Err: errors.New("injected: " + name),
						})
						w.c.storage = fs
						o := w.attempt(t, w.code)
						require.True(t, fs.Fired(), "%s must have fired", name)
						if g.pre {
							// Before the gate the code has not been judged: these faults are answered
							// by the pre-verdict classes (unavailable, storage failure) and are covered
							// by the MFA faultops and #5664/#5713 tests. What this sweep still owes
							// is that none of them delivers a session with the gate unevaluated.
							assert.Nil(t, o.session, "%s: a fault before the code was judged returned a session", name)
							assert.Zero(t, o.sessions, "%s: a fault before the code was judged left a session", name)
							assert.Equal(t, AccountActive, o.state, "%s: the gate must not have run", name)
							return
						}
						require.Nil(t, o.panicked, "%s: a fault must come back as an error, never as a panic (500 where a wrong code gets 401)", name)

						if o.err == nil {
							require.NotNil(t, o.session, "%s: no error and no session", name)
							assert.Equal(t, AccountPasswordResetRequired, o.state,
								"%s: the login was delivered but the account is not password_reset_required -- the expiry gate failed open", name)
							return
						}
						assert.Nil(t, o.session, "%s: a refused login returned a session", name)
						assert.Zero(t, o.sessions, "%s: a refused login must leave no session", name)
						if !g.gate && errors.Is(o.err, ErrMFAVerificationUnavailable) {
							assert.Equal(t, start, o.lockout, "%s: the unavailable hold must cost the lockout nothing", name)
							return
						}
						require.ErrorIs(t, o.err, ErrLoginPostVerdict,
							"%s: the code matched, so a refusal must be post-verdict (answered like a wrong code, audited auth.login_error): %v", name, o.err)
						requireSameLockoutCost(t, control, o.lockout, name)
					})
				}
			}
		})
	}
}
