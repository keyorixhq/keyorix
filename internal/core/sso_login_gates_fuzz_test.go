package core

// ESAML2(b) target: the gates AFTER a successful federated login. For one local account
// whose gate-relevant state the harness chooses (is_active, account state incl. padded,
// upper-case and unknown spellings, brute-force lockout by window or by spent attempts,
// expired password, MFA / passkey enrolment, how the account is bound to the IdP), the
// same account is put through the PASSWORD login and through the SAML login (real parser,
// real sqlite storage, see saml_real_parser_linking_fuzz_test.go), and the outcomes are
// compared against a specification written from the gate documentation, not from the code.
//
// Specification (spec(), "what the same account is refused for by password login"):
//   - refused: !is_active, or the trimmed account state is not one of active,
//     pending_first_login, password_reset_required (blank and unknown fail closed), or the
//     lockout is in effect (stored window in the future, or MaxAttempts failures inside
//     Window). The premise is CHECKED: the password path must refuse exactly these (and
//     ask for the second factor instead of a session for an MFA/passkey account). A
//     premise failure is a fixture error, never adjusted to match.
//   - SAML must refuse exactly when the password path refuses for those reasons, and
//     must never leave the account less restricted than the password path would:
//     account_state after the login equals the state before, except the documented
//     exceptions below.
//
// Documented exceptions (found by grep before asserting; each is pinned by a positive
// check so a vanished exception is also noticed):
//   - MFA/passkey: the IdP is the authenticator, no Keyorix second factor is asked after
//     a federated login (internal/core/sso.go:8, ADR-112 "OIDC ... exempt from the MFA
//     step" at internal/core/account_setup.go:91). A session is therefore expected for an
//     MFA-enrolled account on a SAML login.
//   - Password expiry: the IdP login skips the max-age gate for an account whose credential
//     lives at the IdP (enforceIdPLoginPasswordExpiryGate, internal/core/sso.go:751, #5325).
//     State stays active where the password path would move it to password_reset_required.
//   - A SCIM-owned account (bare external id) in pending_first_login becomes active on its
//     first IdP sign-in (completeIdPFirstLogin, internal/core/sso.go:776, #3655).
//
// What it does NOT verify: CompleteSSO (OIDC) behaviour (TestSSOGatesCallSetMatches pins
// that the two functions call the same gate helpers, nothing about their outcomes); the
// setup-only session flag and the per-request middleware that enforces a restricted
// state; require_mfa policy (the SSO exemption is documented, not exercised here); group
// and role reconcile; Postgres.

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	sgUser = uint(20)
	sgPW   = "Gate#Passw0rd!x1"
	sgMax  = 3
)

var sgStates = []string{AccountActive, AccountSuspended, AccountDeprovisioned, AccountPendingFirstLogin,
	AccountPasswordResetRequired, "", "bogus", " suspended ", "ACTIVE"}

type sgIn struct {
	active   bool
	state    uint8
	lock     uint8 // 0 none, 1 stored window in the future, 2 window in the past, 3 spent attempts inside the window, 4 spent attempts outside the window
	expired  bool
	mfa      bool
	passkey  bool
	extKind  uint8 // 0 sso:corp:g-sub, 1 bare SCIM id, 2 never federated
	pwMaxOff bool  // password max-age policy disabled
}

func (in sgIn) stateStr() string { return sgStates[int(in.state)%len(sgStates)] }
func (in sgIn) ext() string {
	switch in.extKind % 3 {
	case 0:
		return ssoExternalID("corp", "g-sub")
	case 1:
		return "scim-g"
	}
	return ""
}

// spec: does password login refuse this account for state/lock reasons?
func (in sgIn) specRefused() (bool, string) {
	if !in.active {
		return true, "inactive"
	}
	switch strings.TrimSpace(in.stateStr()) {
	case AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired:
	default:
		return true, "state"
	}
	if in.lock == 1 || in.lock == 3 {
		return true, "locked"
	}
	return false, ""
}

type sgWorld struct {
	once sync.Once
	w    *srWorld
	err  error
}

var sgW sgWorld

func sgInit(tb testing.TB) *srWorld {
	sgW.once.Do(func() {
		w, err := srNewWorld()
		if err != nil {
			sgW.err = err
			return
		}
		SetBcryptCostForTesting(bcrypt.MinCost)
		w.core.SetLoginLockoutPolicy(LoginLockoutPolicy{Enabled: true, MaxAttempts: sgMax, Window: time.Hour,
			BaseCooldown: time.Minute, MaxCooldown: time.Hour})
		hash, err := bcrypt.GenerateFromPassword([]byte(sgPW), bcrypt.MinCost)
		if err != nil {
			sgW.err = err
			return
		}
		u := &models.User{ID: sgUser, Username: "gate", UsernameFolded: "gate", Email: "gate@x.io", EmailFolded: "gate@x.io",
			PasswordHash: string(hash), AccountState: AccountActive, IsActive: true}
		sgW.err = w.db.Create(u).Error
		sgW.w = w
	})
	if sgW.err != nil {
		tb.Fatalf("gate world setup: %v", sgW.err)
	}
	return sgW.w
}

// sgReset puts the gate account into the state `in` describes.
func sgReset(tb testing.TB, w *srWorld, in sgIn, ext string) {
	now := time.Now()
	changed := now.Add(-24 * time.Hour)
	if in.expired {
		changed = now.Add(-90 * 24 * time.Hour)
	}
	var lockedUntil, lastFailed *time.Time
	failures := 0
	switch in.lock {
	case 1:
		t := now.Add(30 * time.Minute)
		lockedUntil = &t
	case 2:
		t := now.Add(-30 * time.Minute)
		lockedUntil = &t
	case 3:
		t := now.Add(-5 * time.Minute)
		lastFailed, failures = &t, sgMax
	case 4:
		t := now.Add(-3 * time.Hour)
		lastFailed, failures = &t, sgMax
	}
	w.core.SetPasswordPolicy(PasswordPolicy{MaxAgeDays: map[bool]int{false: 30, true: 0}[in.pwMaxOff]})
	err := w.db.Model(&models.User{}).Where("id = ?", sgUser).Updates(map[string]any{
		"is_active": in.active, "account_state": in.stateStr(), "password_changed_at": changed,
		"login_locked_until": lockedUntil, "last_failed_login_at": lastFailed, "failed_login_attempts": failures,
		"login_lockout_count": 0, "mfa_enabled": in.mfa, "web_authn_enabled": in.passkey, "external_id": ext,
		// INFOSEC-SSO-BINDING-1: an earlier iteration's SAML login records the SSO
		// owner; ext alone decides the account's federation state here.
		"sso_provider": "", "sso_subject": "",
	}).Error
	if err != nil {
		tb.Fatalf("reset gate account: %v", err)
	}
	w.core.ssoProviders["corp"].TrustAssertedEmail = true
}

type sgObs struct {
	pwSession, pwMFA bool
	pwErr            error
	pwState          string
	samlSession      bool
	samlErr          error
	samlState        string
	pre              string
}

func sgState(w *srWorld) string {
	var u models.User
	w.db.Where("id = ?", sgUser).First(&u)
	return u.AccountState
}

var sgSeq int

func sgRun(tb testing.TB, in sgIn) sgObs {
	w := sgInit(tb)
	w.mu.Lock()
	defer w.mu.Unlock()
	var o sgObs
	o.pre = in.stateStr()

	// Password login.
	sgReset(tb, w, in, "") // reading: password login needs a local-credential account (INV-CORE-sso-account-no-local-login refuses an idp-bound one)
	sess, _, err := w.core.Login(context.Background(), &LoginRequest{Username: "gate", Password: sgPW, UserAgent: "ua", IPAddress: "203.0.113.9"})
	o.pwErr, o.pwSession = err, err == nil && sess != nil
	o.pwMFA = errors.Is(err, ErrMFARequired)
	o.pwState = sgState(w)

	// SAML login for the same account (reset again: the password login may have written).
	sgReset(tb, w, in, in.ext())
	sgSeq++
	relay, nonce := fmt.Sprintf("sg-relay-%d", sgSeq), fmt.Sprintf("_sg-req-%d", sgSeq)
	if err := w.db.Create(&models.SSOLoginState{State: relay, Nonce: nonce, Provider: "corp", ReturnTo: "/",
		ExpiresAt: time.Now().Add(5 * time.Minute)}).Error; err != nil {
		tb.Fatalf("login state: %v", err)
	}
	sin := srIn{trust: true, nameID: "g-sub", e1: "gate@x.io"}
	resp, err := srSign(w, sin, nonce, relay)
	if err != nil {
		tb.Fatalf("sign: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, srACS, strings.NewReader(url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		tb.Fatalf("form: %v", err)
	}
	ss, _, _, serr := w.core.CompleteSAML(context.Background(), "corp", req, relay, "ua", "203.0.113.9")
	o.samlErr, o.samlSession = serr, serr == nil && ss != nil
	o.samlState = sgState(w)
	return o
}

// sgVerdict is the oracle; "" = no violation. Premise violations are prefixed "PREMISE".
func sgVerdict(in sgIn, o sgObs) string {
	refused, why := in.specRefused()
	// Premise: the password path refuses exactly what the specification says.
	switch {
	case refused && o.pwSession:
		return fmt.Sprintf("PREMISE: password login minted a session for a %s-refused account", why)
	case refused && o.pwMFA:
		return fmt.Sprintf("PREMISE: password login reached the second-factor step for a %s-refused account", why)
	case !refused && !o.pwSession && !o.pwMFA:
		return fmt.Sprintf("PREMISE: password login refused an account the specification accepts: %v", o.pwErr)
	case !refused && (in.mfa || in.passkey) && o.pwSession:
		return "PREMISE: password login minted a session for an MFA/passkey account without a second factor"
	}
	if refused && o.samlSession {
		return fmt.Sprintf("federated login minted a session for an account password login refuses (%s: is_active=%v state=%q lock=%d)",
			why, in.active, in.stateStr(), in.lock)
	}
	if !refused && !o.samlSession {
		return fmt.Sprintf("federated login refused an account password login accepts: %v", o.samlErr)
	}
	if o.samlSession {
		want := o.pre
		if NormalizeAccountState(o.pre) == AccountPendingFirstLogin && in.extKind%3 == 1 {
			want = AccountActive // documented exception: SCIM-owned first IdP sign-in (#3655)
		}
		if o.samlState != want {
			return fmt.Sprintf("federated login changed account_state %q -> %q (want %q)", o.pre, o.samlState, want)
		}
	}
	return ""
}

func FuzzSSOLoginGatesMatchPasswordLogin(f *testing.F) {
	type seed struct {
		active                bool
		state, lock           uint8
		expired, mfa, passkey bool
		extKind               uint8
		pwMaxOff              bool
	}
	for _, s := range []seed{
		{true, 0, 0, false, false, false, 0, false},  // clean account
		{false, 0, 0, false, false, false, 0, false}, // inactive
		{true, 1, 0, false, false, false, 0, false},  // suspended
		{true, 2, 0, false, false, false, 1, false},  // deprovisioned
		{true, 3, 0, false, false, false, 0, false},  // pending_first_login, sso-bound
		{true, 3, 0, false, false, false, 1, false},  // pending_first_login, SCIM-owned
		{true, 4, 0, false, false, false, 0, false},  // password_reset_required
		{true, 5, 0, false, false, false, 0, false},  // blank state
		{true, 6, 0, false, false, false, 0, false},  // unknown state
		{true, 7, 0, false, false, false, 0, false},  // padded " suspended "
		{true, 8, 0, false, false, false, 0, false},  // "ACTIVE" (wrong case)
		{true, 0, 1, false, false, false, 0, false},  // lock window in force
		{true, 0, 2, false, false, false, 0, false},  // lock window over
		{true, 0, 3, false, false, false, 0, false},  // spent attempts inside window
		{true, 0, 4, false, false, false, 0, false},  // spent attempts outside window
		{true, 0, 0, true, false, false, 0, false},   // expired password
		{true, 0, 0, true, false, false, 2, false},   // expired password, never federated (claimed on login)
		{true, 0, 0, false, true, false, 0, false},   // TOTP enrolled
		{true, 0, 0, false, false, true, 1, false},   // passkey enrolled
		{true, 3, 3, true, true, true, 1, false},     // everything at once
	} {
		f.Add(s.active, s.state, s.lock, s.expired, s.mfa, s.passkey, s.extKind, s.pwMaxOff)
	}
	// Liveness: clean account logs in on both paths.
	if o := sgRun(f, sgIn{active: true}); !o.pwSession || !o.samlSession {
		f.Fatalf("liveness: clean account did not log in on both paths: %+v", o)
	}
	f.Fuzz(func(t *testing.T, active bool, state, lock uint8, expired, mfa, passkey bool, extKind uint8, pwMaxOff bool) {
		in := sgIn{active: active, state: state, lock: lock % 5, expired: expired, mfa: mfa, passkey: passkey, extKind: extKind, pwMaxOff: pwMaxOff}
		var o sgObs
		fuzzutil.Guard(t.Fatalf, "Login+CompleteSAML", func() { o = sgRun(t, in) })
		if msg := sgVerdict(in, o); msg != "" {
			t.Fatalf("%s\ninput: %+v state=%q\nobserved: %+v", msg, in, in.stateStr(), o)
		}
	})
}

// TestSSOGatesOracle_RedProof: silent on the correct outcomes, names planted violations,
// and goes red when real-code outcomes are judged against a mismatched specification.
// It does not mutate the code under test: the real-code red proof (temporary sso.go
// mutations, reverted) is recorded in PR #5677 only.
func TestSSOGatesOracle_RedProof(t *testing.T) {
	okPW := sgObs{pwSession: true, samlSession: true, pre: AccountActive, pwState: AccountActive, samlState: AccountActive}
	if msg := sgVerdict(sgIn{active: true}, okPW); msg != "" {
		t.Fatalf("oracle rejects the correct clean login: %s", msg)
	}
	refused := sgObs{pwErr: fmt.Errorf("no"), samlErr: fmt.Errorf("no"), pre: AccountSuspended}
	if msg := sgVerdict(sgIn{active: true, state: 1}, refused); msg != "" {
		t.Fatalf("oracle flags a correct refusal: %s", msg)
	}
	for name, c := range map[string]struct {
		in sgIn
		o  sgObs
	}{
		"session for a suspended account":   {sgIn{active: true, state: 1}, sgObs{pwErr: fmt.Errorf("no"), samlSession: true, pre: AccountSuspended, samlState: AccountSuspended}},
		"session for an inactive account":   {sgIn{active: false}, sgObs{pwErr: fmt.Errorf("no"), samlSession: true, pre: AccountActive, samlState: AccountActive}},
		"session for a locked account":      {sgIn{active: true, lock: 1}, sgObs{pwErr: fmt.Errorf("no"), samlSession: true, pre: AccountActive, samlState: AccountActive}},
		"session for blank state":           {sgIn{active: true, state: 5}, sgObs{pwErr: fmt.Errorf("no"), samlSession: true, pre: "", samlState: ""}},
		"saml clears password_reset":        {sgIn{active: true, state: 4}, sgObs{pwSession: true, samlSession: true, pre: AccountPasswordResetRequired, samlState: AccountActive}},
		"saml clears pending, non-SCIM":     {sgIn{active: true, state: 3}, sgObs{pwSession: true, samlSession: true, pre: AccountPendingFirstLogin, samlState: AccountActive}},
		"saml over-refuses":                 {sgIn{active: true}, sgObs{pwSession: true, samlErr: fmt.Errorf("no"), pre: AccountActive}},
		"premise: password lets locked in":  {sgIn{active: true, lock: 1}, sgObs{pwSession: true, pre: AccountActive}},
		"premise: mfa account gets session": {sgIn{active: true, mfa: true}, sgObs{pwSession: true, samlSession: true, pre: AccountActive, samlState: AccountActive}},
	} {
		if sgVerdict(c.in, c.o) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}
	// Documented exceptions stay silent (and are pinned on the real code below).
	scim := sgObs{pwSession: true, samlSession: true, pre: AccountPendingFirstLogin, samlState: AccountActive}
	if msg := sgVerdict(sgIn{active: true, state: 3, extKind: 1}, scim); msg != "" {
		t.Errorf("oracle flags the documented SCIM first-login exception: %s", msg)
	}

	// Real code, true expectations (green) ...
	for name, c := range map[string]struct {
		in               sgIn
		wantSAML, wantPW bool
		wantState        string
	}{
		"clean":             {sgIn{active: true}, true, true, AccountActive},
		"mfa exemption":     {sgIn{active: true, mfa: true}, true, false, AccountActive},
		"expiry exemption":  {sgIn{active: true, expired: true}, true, true, AccountActive}, // password path: password_reset_required
		"scim first login":  {sgIn{active: true, state: 3, extKind: 1}, true, true, AccountActive},
		"pending, sso":      {sgIn{active: true, state: 3}, true, true, AccountPendingFirstLogin},
		"suspended":         {sgIn{active: true, state: 1}, false, false, AccountSuspended},
		"locked":            {sgIn{active: true, lock: 1}, false, false, AccountActive},
		"spent attempts":    {sgIn{active: true, lock: 3}, false, false, AccountActive},
		"attempts aged out": {sgIn{active: true, lock: 4}, true, true, AccountActive},
		"padded suspended":  {sgIn{active: true, state: 7}, false, false, " suspended "},
		"wrong-case ACTIVE": {sgIn{active: true, state: 8}, false, false, "ACTIVE"},
	} {
		o := sgRun(t, c.in)
		if o.samlSession != c.wantSAML {
			t.Errorf("%s: SAML session=%v, want %v (%v)", name, o.samlSession, c.wantSAML, o.samlErr)
		}
		if o.samlSession && o.samlState != c.wantState {
			t.Errorf("%s: state after SAML %q, want %q", name, o.samlState, c.wantState)
		}
		if msg := sgVerdict(c.in, o); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
	if o := sgRun(t, sgIn{active: true, expired: true}); o.pwState != AccountPasswordResetRequired {
		t.Errorf("premise of the expiry exception: password login left state %q, want password_reset_required", o.pwState)
	}
	// ... and red: judge real outcomes against a mismatched specification or planted
	// observations (the code itself is not mutated here).
	//  (1) the account is suspended in storage but the oracle is told it is active and
	//  the lockout/expiry specification says nothing else: a federated session for it is
	//  caught as a premise break (password refuses what spec accepts), proving the
	//  oracle reads the real outcomes.
	o := sgRun(t, sgIn{active: true, state: 1})
	if msg := sgVerdict(sgIn{active: true}, o); msg == "" {
		t.Errorf("oracle did not go red when the world refuses what the spec accepts")
	}
	//  (2) the real code's refusal is read as a violation when the spec says the
	//  account is clean (federated over-refusal path).
	if msg := sgVerdict(sgIn{active: true}, sgObs{pwSession: true, samlErr: o.samlErr, pre: AccountActive}); msg == "" {
		t.Errorf("oracle did not flag a real refusal as over-refusal")
	}
	//  (3) a session the real code does mint (clean account) is flagged when the spec
	//  says the account is refused.
	oc := sgRun(t, sgIn{active: true})
	if msg := sgVerdict(sgIn{active: true, lock: 1}, sgObs{pwErr: fmt.Errorf("no"), samlSession: oc.samlSession, pre: AccountActive, samlState: oc.samlState}); msg == "" {
		t.Errorf("oracle did not flag a real session for a spec-refused account")
	}
}

// TestSSOGatesCallSetMatches pins, from the source, that CompleteSSO and CompleteSAML
// run the same login gates (derived by parsing sso.go, not asserted by hand). It checks
// the call SET only: not order, not arguments, not outcomes.
func TestSSOGatesCallSetMatches(t *testing.T) {
	gates := []string{"AccountLoginBlocked", "loginLocked", "recheckLoginLockFailClosed",
		"enforceIdPLoginPasswordExpiryGate", "completeIdPFirstLogin", "mintAuditedLoginSession", "clearLoginFailures"}
	src, err := parseGateCalls("sso.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"CompleteSSO", "CompleteSAML"} {
		calls := src[fn]
		if calls == nil {
			t.Fatalf("%s not found in sso.go", fn)
		}
		for _, g := range gates {
			if !slices.Contains(calls, g) {
				t.Errorf("%s does not call %s", fn, g)
			}
		}
	}
	// Red proof of the helper on synthetic source: a function without the gate is reported.
	calls, err := parseGateCallsSrc("package p\nfunc A(){ loginLocked() }\nfunc B(){ }\n")
	if err != nil || !slices.Contains(calls["A"], "loginLocked") || slices.Contains(calls["B"], "loginLocked") {
		t.Fatalf("call collector broken: %v %v", calls, err)
	}
}

func parseGateCalls(file string) (map[string][]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		return nil, err
	}
	return collectCalls(f), nil
}

func parseGateCallsSrc(src string) (map[string][]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), "gates_src", src, 0)
	if err != nil {
		return nil, err
	}
	return collectCalls(f), nil
}

func collectCalls(f *ast.File) map[string][]string {
	out := map[string][]string{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if ce, ok := n.(*ast.CallExpr); ok {
				switch fn := ce.Fun.(type) {
				case *ast.Ident:
					out[fd.Name.Name] = append(out[fd.Name.Name], fn.Name)
				case *ast.SelectorExpr:
					out[fd.Name.Name] = append(out[fd.Name.Name], fn.Sel.Name)
				}
			}
			return true
		})
		if out[fd.Name.Name] == nil {
			out[fd.Name.Name] = []string{}
		}
	}
	return out
}
