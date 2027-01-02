package core

// webauthn_login_expiry_gate_fault_sweep_test.go — LOGIN-GATE-SWEEP-TAILS-1 item 3.
// FinishWebAuthnLogin (second factor) and FinishWebAuthnPasswordlessLogin (passkey)
// run enforcePasswordExpiryGate after the assertion verified, and had no fault
// sweep. Same trace-diff method as mfa_login_expiry_gate_fault_sweep_test.go: one
// correct login is traced with the password expired and not, the gate's calls are
// the one contiguous run the expired trace adds, and every call of the expired
// trace is faulted with every kind.
//
// For every faulted call:
//
//   - a session is delivered only when the account is password_reset_required (a
//     session with the account still active means the gate failed open), and the
//     gate's row is then written or owed, with the entry's own login row;
//   - a refusal leaves no session, and a refusal at or after the gate is
//     ErrLoginPostVerdict (answered like a failed assertion);
//   - the second factor pays exactly the lockout cost of a corrupted signature; the
//     passkey path is not counted (newLoginCompletionNotCounted), so its failure
//     count must not move;
//   - a panic is tolerated only before the gate (the assertion is still being
//     judged; login_write_panic_test.go owns those) and never leaves a session.
//
// SSO and SAML are pinned separately at the bottom: the IdP login skips the gate
// for every account with an external id (#5325), so its trace must not change.
//
// Does NOT verify the HTTP status mapping, CompleteSSO (OIDC; its gate call is the
// same helper, pinned by TestSSOGatesCallSetMatches), or Postgres.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

type wnGateEntry struct {
	name         string
	passwordless bool
	loginRow     string
}

var wnGateEntries = []wnGateEntry{
	{name: "second-factor", loginRow: "webauthn.login_verified"},
	{name: "passkey", passwordless: true, loginRow: "webauthn.passwordless_login"},
}

// wnCoreFactory builds the newWebAuthnSpecTestCore world on one backend.
type wnCoreFactory func(t *testing.T) (*KeyorixCore, *gorm.DB)

type wnGateWorld struct {
	c       *KeyorixCore
	db      *gorm.DB
	run     func() (*models.Session, error)
	entry   wnGateEntry
	corrupt bool
}

// newWNGateWorld is alice with the spec vector's passkey at MaxAttempts-1. corrupt
// tampers the signature (the control: a failed assertion).
func newWNGateWorld(t *testing.T, mk wnCoreFactory, e wnGateEntry, expired, corrupt bool) *wnGateWorld {
	t.Helper()
	ctx := context.Background()
	c, db := mk(t)
	require.NoError(t, db.AutoMigrate(&models.PendingAuditEvent{}))
	seedSpecCredential(t, c, db, 1)
	c.loginLockout = postVerdictParityPolicy
	p := DefaultPasswordPolicy()
	p.MaxAgeDays = 1
	c.SetPasswordPolicy(p)
	changed := c.now().Add(-time.Hour)
	if expired {
		changed = c.now().Add(-30 * 24 * time.Hour)
	}
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Update("password_changed_at", changed).Error)
	putAtThresholdMinusOne(t, db, 1)

	parsed, challenge := specLoginAssertion(t)
	if corrupt {
		sig := append([]byte(nil), parsed.Response.Signature...)
		sig[0] ^= 0xFF
		parsed.Response.Signature = sig
	}
	w := &wnGateWorld{c: c, db: db, entry: e, corrupt: corrupt}
	if e.passwordless {
		parsed.Response.UserHandle = specWebAuthnID(1)
		token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
		require.NoError(t, err)
		w.run = func() (*models.Session, error) {
			s, _, _, err := w.c.FinishWebAuthnPasswordlessLogin(ctx, token, "ua", "203.0.113.5", parsed)
			return s, err
		}
		return w
	}
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
	require.NoError(t, err)
	w.run = func() (*models.Session, error) {
		s, _, _, err := w.c.FinishWebAuthnLogin(ctx, ch, token, "ua", "203.0.113.5", parsed)
		return s, err
	}
	return w
}

func (w *wnGateWorld) attempt(t *testing.T) mfaGateOutcome {
	t.Helper()
	var o mfaGateOutcome
	func() {
		defer func() { o.panicked = recover() }()
		o.session, o.err = w.run()
	}()
	o.lockout = readLockoutState(t, w.db, 1)
	var u models.User
	require.NoError(t, w.db.First(&u, 1).Error)
	o.state = NormalizeAccountState(u.AccountState)
	require.NoError(t, w.db.Model(&models.Session{}).Count(&o.sessions).Error)
	return o
}

func wnLoginCalls(t *testing.T, mk wnCoreFactory, e wnGateEntry, expired bool) []faultstorage.CallRecord {
	t.Helper()
	w := newWNGateWorld(t, mk, e, expired, false)
	fs := faultstorage.NewFaultyStorage(w.c.storage, nil)
	w.c.storage = fs
	o := w.attempt(t)
	require.Nil(t, o.panicked)
	require.NoError(t, o.err, "unfaulted correct login (%s, expired=%v)", e.name, expired)
	require.NotNil(t, o.session)
	return fs.Calls()
}

// wnSweepCalls diffs the expired and unexpired traces; pre marks the calls before
// the gate's run.
func wnSweepCalls(t *testing.T, mk wnCoreFactory, e wnGateEntry) []mfaSweepCall {
	t.Helper()
	expired, plain := wnLoginCalls(t, mk, e, true), wnLoginCalls(t, mk, e, false)
	n := len(expired) - len(plain)
	require.Positive(t, n, "%s: an expired password must add the gate's storage calls", e.name)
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

func TestWebAuthnLogin_ExpiryGateEveryStorageFaultIsDeniedLikeAFailedAssertionOrHolds(t *testing.T) {
	t.Parallel()
	wnExpiryGateEveryStorageFault(t, newWebAuthnSpecTestCore)
}

// The same sweep over a migrated Postgres database (skipped without
// KEYORIX_TEST_PG_DSN).
func TestWebAuthnLogin_ExpiryGateEveryStorageFaultIsDeniedLikeAFailedAssertionOrHolds_Postgres(t *testing.T) {
	pgTestDSN(t)
	t.Parallel()
	wnExpiryGateEveryStorageFault(t, newWebAuthnSpecTestCorePostgres)
}

func wnExpiryGateEveryStorageFault(t *testing.T, mk wnCoreFactory) {
	t.Helper()

	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, e := range wnGateEntries {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()

			// Control: the unfaulted expired login delivers, with the gate's row and its own.
			cw := newWNGateWorld(t, mk, e, true, false)
			co := cw.attempt(t)
			require.Nil(t, co.panicked)
			require.NoError(t, co.err)
			require.Equal(t, AccountPasswordResetRequired, co.state)
			requireExpiryGateRow(t, cw.db, "control")
			requireLoginRows(t, cw.db, "control", e.loginRow)

			// Cost of a failed assertion.
			kw := newWNGateWorld(t, mk, e, true, true)
			start := readLockoutState(t, kw.db, 1)
			ko := kw.attempt(t)
			require.Error(t, ko.err)
			require.Nil(t, ko.panicked)
			if e.passwordless {
				// a failed discoverable assertion identifies nobody: nothing is counted
				require.Equal(t, start, ko.lockout)
			}
			control := ko.lockout

			for _, g := range wnSweepCalls(t, mk, e) {
				for _, kind := range kinds {
					name := fmt.Sprintf("%s#%d/%s", g.method, g.nth, kind)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						w := newWNGateWorld(t, mk, e, true, false)
						fs := faultstorage.NewFaultyStorage(w.c.storage, &faultstorage.FaultSpec{
							Method: g.method, NthCall: g.nth, Kind: kind, Err: errors.New("injected: " + name),
						})
						w.c.storage = fs
						o := w.attempt(t)
						require.True(t, fs.Fired(), "%s must have fired", name)

						if o.panicked != nil {
							assert.True(t, g.pre, "%s: a fault at or after the gate must come back as an error, never a panic", name)
							assert.Nil(t, o.session, "%s: a panicking login returned a session", name)
							assert.Zero(t, o.sessions, "%s: a panicking login left a session", name)
							return
						}
						if o.state == AccountPasswordResetRequired {
							requireExpiryGateRow(t, w.db, name)
						}
						if o.err == nil {
							require.NotNil(t, o.session, "%s: no error and no session", name)
							assert.Equal(t, AccountPasswordResetRequired, o.state,
								"%s: the login was delivered but the account is not password_reset_required -- the expiry gate failed open", name)
							requireLoginRows(t, w.db, name, e.loginRow)
							return
						}
						assert.Nil(t, o.session, "%s: a refused login returned a session", name)
						assert.Zero(t, o.sessions, "%s: a refused login must leave no session", name)
						if g.pre {
							return
						}
						require.ErrorIs(t, o.err, ErrLoginPostVerdict,
							"%s: the assertion verified, so a refusal must be post-verdict: %v", name, o.err)
						if e.passwordless {
							assert.Equal(t, start, o.lockout, "%s: the passkey path is not counted", name)
						} else {
							requireSameLockoutCost(t, control, o.lockout, name)
						}
					})
				}
			}
		})
	}
}

// TestIdPLogin_ExpiredPasswordAddsNoGateCalls pins the SAML login's side of the gate:
// enforceIdPLoginPasswordExpiryGate returns before any storage call for an account
// with an external id (every account resolveSSOUser returns carries one), so an
// expired local password adds nothing to the trace and there is no gate run to
// sweep. If the skip is ever removed, the traces differ and this fails, and the
// SAML login then needs the trace-diff sweep of the other four entries.
func TestIdPLogin_ExpiredPasswordAddsNoGateCalls(t *testing.T) {
	t.Parallel()

	trace := func(t *testing.T, expired bool) []string {
		t.Helper()
		w, err := srNewWorld()
		require.NoError(t, err)
		w.core.ssoProviders["corp"].TrustAssertedEmail = true
		w.core.SetPasswordPolicy(PasswordPolicy{MaxAgeDays: 1})
		changed := time.Now().Add(-time.Hour)
		if expired {
			changed = time.Now().Add(-30 * 24 * time.Hour)
		}
		require.NoError(t, w.db.Model(&models.User{}).Where("id = ?", srVictim).Updates(map[string]any{
			"password_changed_at": changed, "external_id": ssoExternalID("corp", "g-sub"),
		}).Error)
		relay, nonce := "wn-relay", "_wn-req"
		require.NoError(t, w.db.Create(&models.SSOLoginState{State: relay, Nonce: nonce, Provider: "corp", ReturnTo: "/",
			ExpiresAt: time.Now().Add(5 * time.Minute)}).Error)
		resp, err := srSign(w, srIn{trust: true, nameID: "g-sub", e1: "victim@x.io"}, nonce, relay)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, srACS, strings.NewReader(url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		require.NoError(t, req.ParseForm())
		fs := faultstorage.NewFaultyStorage(w.core.storage, nil)
		w.core.storage = fs
		sess, _, _, serr := w.core.CompleteSAML(context.Background(), "corp", req, relay, "ua", "203.0.113.9")
		require.NoError(t, serr, "unfaulted SAML login (expired=%v)", expired)
		require.NotNil(t, sess)
		var u models.User
		require.NoError(t, w.db.First(&u, srVictim).Error)
		assert.Equal(t, AccountActive, NormalizeAccountState(u.AccountState), "an IdP login must not move the account to password_reset_required")
		var methods []string
		for _, r := range fs.Calls() {
			methods = append(methods, r.Method)
		}
		return methods
	}
	expired, plain := trace(t, true), trace(t, false)
	require.NotEmpty(t, plain)
	assert.Equal(t, plain, expired, "an expired local password must add no storage call to the SAML login")
}
