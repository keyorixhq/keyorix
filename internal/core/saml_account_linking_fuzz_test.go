package core

// EM-5 target: the glue in KeyorixCore.CompleteSAML between a validated assertion
// and the Keyorix account it logs in: login-state consumption, the InResponseTo
// binding, resolveSSOUser's subject lookup and email-claim account linking, the
// first-federation claim, and the login gates before a session is minted.
//
// Inventory. The ACS handler passes the RelayState and the request to CompleteSAML.
// The SAML library (signature, audience, time) is covered by the internal/saml
// targets and is replaced here by a stub that returns an assertion the harness
// chose: the assertion is "validated" by construction, so everything this target
// finds is in keyorix's own code. The assertion's subject and email are fuzzed
// (an IdP controls both), as are the state row (provider, expiry), the provider's
// TrustAssertedEmail opt-in and the shape of the account an email could match
// (never federated, bound to this provider, bound to ANOTHER provider, bare SCIM
// external id, suspended, inactive).
//
// Oracle (specification, not a copy of resolveSSOUser). A session minted for user U
// implies ALL of:
//   - the state row named this provider and had not expired, and the stub saw
//     exactly the AuthnRequest ID stored with that row as the only acceptable
//     InResponseTo (a replayed or cross-request assertion cannot be matched);
//   - U is active and its account state is one that allows login (active,
//     pending_first_login, password_reset_required; blank and unknown fail closed);
//   - U is the account the assertion's identity names: U's stored external id is
//     "sso:<this provider>:<subject>" (non-empty subject), OR the provider trusts
//     asserted emails and the asserted email equals U's email exactly and U is not
//     bound to another provider's scoped identity (never federated, bound to this
//     provider, or a non-SSO bare external id, all by design);
//   - the only write is the first-federation claim of a never-federated account by
//     the verified-email route, and it stamps "sso:<this provider>:<subject>".
// That write clause is checked on EVERY outcome, refused logins included (at most one
// claim, only for the never-federated account owning the asserted trusted email, from
// a valid login state): the real code refuses a login whose claim went wrong, so the
// refused branch is where a wrong claim shows. Current production claims a suspended or
// inactive never-federated account before the login gate refuses it; that is allowed.
// With AutoProvision off, no account may be created, so any session is for an
// existing account.
//
// Not covered: the real SAML parser and storage (MockStorage with canned rows; the
// email match is exact here, fold equivalence is FuzzDomainAllowlistAgreesWithFold),
// auto-provisioning, group/role reconciliation, lockout, the password-expiry gate,
// concurrency between replicas (the claim's conditional write is a fixed "true").

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	samlLinkProvider = "corp"
	samlLinkRelay    = "relay-issued"
	samlLinkNonce    = "req-issued"
	samlLinkVictimID = uint(9)
	samlLinkBoundID  = uint(7)
	samlLinkVictimEm = "victim@x.io"
	samlLinkBoundSub = "bound-sub"
)

var samlLinkNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type samlLinkIn struct {
	trust       bool
	sub, email  string
	rowProvider string // provider of the stored login state
	rowExpires  int64  // seconds after samlLinkNow
	victimExt   string // initial external_id of the account owning samlLinkVictimEm
	victimLive  bool   // IsActive
	victimState string // account state
}

// samlLinkObs is what the fake world saw while CompleteSAML ran.
type samlLinkObs struct {
	sessionUser uint // 0: none minted
	sessions    int
	claims      []samlLinkClaim
	parseIDs    []string
	consumed    []string
}

type samlLinkClaim struct {
	id  uint
	ext string
}

func samlLinkExts(sel uint8, sub string) string {
	switch sel % 6 {
	case 0:
		return ""
	case 1:
		return "sso:" + samlLinkProvider + ":victim-sub"
	case 2:
		return "sso:other:victim-sub"
	case 3:
		return "scim-ext-1"
	case 4:
		return "sso:" + samlLinkProvider + ":"
	default:
		return "sso:" + samlLinkProvider + ":" + sub // bound to this very subject
	}
}

var samlLinkStates = []string{AccountActive, AccountSuspended, AccountDeprovisioned, AccountPendingFirstLogin, ""}

// samlLinkRun builds the fake world for in, runs one ACS callback with relay and
// returns what it observed.
func samlLinkRun(in samlLinkIn, relay string) (obs samlLinkObs, err error) {
	store := new(MockStorage)
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: in.sub, Email: in.email, Name: "N"}}
	p := &SSOProvider{Name: samlLinkProvider, Type: "saml", SAML: stub, AutoProvision: false, TrustAssertedEmail: in.trust}
	c := &KeyorixCore{storage: store, now: func() time.Time { return samlLinkNow },
		ssoProviders: map[string]*SSOProvider{samlLinkProvider: p}}

	row := &models.SSOLoginState{Provider: in.rowProvider, Nonce: samlLinkNonce, ReturnTo: "/dash",
		ExpiresAt: samlLinkNow.Add(time.Duration(in.rowExpires) * time.Second)}
	store.On("ConsumeSSOLoginState", mock.Anything, samlLinkRelay).Run(func(a mock.Arguments) {
		obs.consumed = append(obs.consumed, a.String(1))
	}).Return(row, nil).Once()
	store.On("ConsumeSSOLoginState", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.consumed = append(obs.consumed, a.String(1))
	}).Return((*models.SSOLoginState)(nil), errors.New("not found"))

	victim := func() *models.User {
		return &models.User{ID: samlLinkVictimID, Email: samlLinkVictimEm, IsActive: in.victimLive,
			AccountState: in.victimState, ExternalID: in.victimExt}
	}
	bound := func() *models.User {
		return &models.User{ID: samlLinkBoundID, Email: "bound@x.io", IsActive: true, AccountState: AccountActive,
			ExternalID: ssoExternalID(samlLinkProvider, samlLinkBoundSub)}
	}
	live := victim() // GetUser's view: what a re-read after the claim sees
	store.On("GetUserByExternalID", mock.Anything, ssoExternalID(samlLinkProvider, samlLinkBoundSub)).Return(bound(), nil)
	if in.victimExt != "" && in.victimExt != ssoExternalID(samlLinkProvider, samlLinkBoundSub) {
		store.On("GetUserByExternalID", mock.Anything, in.victimExt).Return(victim(), nil)
	}
	store.On("GetUserByExternalID", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound())
	store.On("GetUserByEmail", mock.Anything, samlLinkVictimEm).Return(victim(), nil)
	store.On("GetUserByEmail", mock.Anything, "bound@x.io").Return(bound(), nil)
	store.On("GetUserByEmail", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound())
	// The victim holds no role, so the administrator-tier refusal of the email
	// claim (refuseSSOEmailLinkOfAdmin) lets the claim proceed.
	store.On("GetUserRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
	store.On("GetUserGroupRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
	store.On("GetUser", mock.Anything, samlLinkVictimID).Return(live, nil).Maybe()
	store.On("GetUser", mock.Anything, samlLinkBoundID).Return(bound(), nil).Maybe()
	store.On("ClaimUserExternalIDIfUnset", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		id, ext := a.Get(1).(uint), a.String(2)
		obs.claims = append(obs.claims, samlLinkClaim{id, ext})
		if id == samlLinkVictimID && live.ExternalID == "" {
			live.ExternalID = ext
		}
	}).Return(true, nil).Maybe()
	store.On("CreateSession", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.sessions++
		obs.sessionUser = a.Get(1).(*models.Session).UserID
	}).Return(&models.Session{ID: 1, SessionToken: "tok"}, nil).Maybe()
	// A SCIM-owned account in pending_first_login completes its first login here.
	store.On("SetAccountStateIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Maybe()
	store.On("UpdateLastLogin", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil).Maybe()

	_, _, _, err = c.CompleteSAML(context.Background(), samlLinkProvider,
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil), relay, "ua", "203.0.113.9")
	obs.parseIDs = stub.gotRequestIDs
	return obs, err
}

// samlLinkVerdict is the oracle; "" means no violation. relay is the callback's
// RelayState.
func samlLinkVerdict(in samlLinkIn, relay string, obs samlLinkObs) string {
	// The claim write is checked on every outcome: resolveSSOUser refuses a login whose
	// re-read does not carry the expected external id, so a wrong claim usually ends in a
	// refusal and no session. At most one claim is allowed; a suspended or inactive
	// never-federated account is still claimed before the login gate refuses it (main
	// behaviour), so the account's state is not a precondition here.
	if len(obs.claims) > 1 {
		return "more than one external_id claim for one assertion"
	}
	for _, cl := range obs.claims {
		if cl.id != samlLinkVictimID || in.victimExt != "" || !in.trust || in.email != samlLinkVictimEm ||
			cl.ext != ssoExternalID(samlLinkProvider, in.sub) ||
			relay != samlLinkRelay || in.rowProvider != samlLinkProvider || in.rowExpires < 0 ||
			!slices.Equal(obs.parseIDs, []string{samlLinkNonce}) {
			return "external_id claimed outside the verified-email first-federation route"
		}
	}
	if obs.sessions == 0 && obs.sessionUser == 0 {
		return "" // no login: nothing else here can be a takeover
	}
	if obs.sessions != 1 {
		return "more than one session minted for one assertion"
	}
	if relay != samlLinkRelay || !slices.Equal(obs.consumed, []string{relay}) {
		return "session minted without consuming exactly the issued relay state once"
	}
	if in.rowProvider != samlLinkProvider {
		return "session minted from a login state of another provider"
	}
	// Reading taken: a state is expired strictly AFTER its ExpiresAt (CompleteSAML
	// uses now.After(ExpiresAt)), so the single instant now == ExpiresAt is still
	// valid. The one-instant boundary is a convention, not an exposure.
	if in.rowExpires < 0 {
		return "session minted from an expired login state"
	}
	if !slices.Equal(obs.parseIDs, []string{samlLinkNonce}) {
		return "assertion accepted without InResponseTo bound to the stored request ID"
	}
	var ext, email string
	switch obs.sessionUser {
	case samlLinkVictimID:
		ext, email = in.victimExt, samlLinkVictimEm
		if !in.victimLive || !slices.Contains([]string{AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired},
			strings.TrimSpace(in.victimState)) {
			return "session minted for a suspended or inactive account"
		}
	case samlLinkBoundID:
		ext, email = ssoExternalID(samlLinkProvider, samlLinkBoundSub), "bound@x.io"
	default:
		return "session minted for an account that does not exist in the world"
	}
	bySubject := in.sub != "" && ext == ssoExternalID(samlLinkProvider, in.sub)
	byEmail := in.trust && in.email != "" && in.email == email &&
		(ext == "" || strings.HasPrefix(ext, "sso:"+samlLinkProvider+":") || !strings.HasPrefix(ext, "sso:"))
	if !bySubject && !byEmail {
		return "session minted for an account the assertion does not name (subject " +
			"and trusted-email routes both fail)"
	}
	for _, cl := range obs.claims {
		if cl.id != obs.sessionUser {
			return "external_id claimed outside the verified-email first-federation route"
		}
	}
	return ""
}

func samlLinkClamp(in *samlLinkIn) {
	in.rowExpires = max(-1_000_000, min(1_000_000, in.rowExpires))
}

func FuzzCompleteSAMLAccountLinking(f *testing.F) {
	type seed struct {
		trust      bool
		sub, email string
		rowProv    string
		rowExp     int64
		extSel     uint8
		live       bool
		stateSel   uint8
		relay      string
	}
	const corp, v = samlLinkProvider, samlLinkVictimEm
	for _, s := range []seed{
		{false, samlLinkBoundSub, "", corp, 300, 0, true, 0, samlLinkRelay},          // subject login, bound account
		{true, "new-sub", v, corp, 300, 0, true, 0, samlLinkRelay},                   // trusted email links never-federated account
		{false, "new-sub", v, corp, 300, 0, true, 0, samlLinkRelay},                  // untrusted email: refused
		{true, "new-sub", v, corp, 300, 2, true, 0, samlLinkRelay},                   // account bound to ANOTHER provider
		{true, "", v, corp, 300, 0, true, 0, samlLinkRelay},                          // subject-less assertion
		{true, "new-sub", v, corp, 300, 3, true, 0, samlLinkRelay},                   // bare SCIM external id
		{true, "new-sub", v, corp, 300, 1, true, 0, samlLinkRelay},                   // other subject, same provider
		{true, "new-sub", "VICTIM@x.io", corp, 300, 0, true, 0, samlLinkRelay},       // case variant, exact store
		{true, "new-sub", v + " ", corp, 300, 0, true, 0, samlLinkRelay},             // trailing blank
		{true, "new-sub", v, corp, -5, 0, true, 0, samlLinkRelay},                    // expired state
		{true, "new-sub", v, "other", 300, 0, true, 0, samlLinkRelay},                // state of another provider
		{true, "new-sub", v, corp, 300, 0, true, 0, "relay-other"},                   // relay state never issued
		{true, "new-sub", v, corp, 300, 0, true, 1, samlLinkRelay},                   // suspended
		{true, "new-sub", v, corp, 300, 0, false, 0, samlLinkRelay},                  // inactive
		{true, "new-sub", v, corp, 300, 0, true, 2, samlLinkRelay},                   // deprovisioned
		{true, samlLinkBoundSub, "bound@x.io", corp, 300, 0, true, 0, samlLinkRelay}, // consistent identity
		{true, samlLinkBoundSub, v, corp, 300, 0, true, 0, samlLinkRelay},            // subject of one account, email of another
	} {
		f.Add(s.trust, s.sub, s.email, s.rowProv, s.rowExp, s.extSel, s.live, s.stateSel, s.relay)
	}

	// Liveness: the pristine seeds start where they claim.
	live := func(in samlLinkIn) samlLinkObs {
		o, _ := samlLinkRun(in, samlLinkRelay)
		return o
	}
	base := samlLinkIn{trust: true, sub: "new-sub", email: v, rowProvider: corp, rowExpires: 300,
		victimLive: true, victimState: AccountActive}
	if o := live(base); o.sessionUser != samlLinkVictimID || len(o.claims) != 1 {
		f.Fatalf("liveness: trusted email did not link and log in the victim: %+v", o)
	}
	bySub := base
	bySub.trust, bySub.sub, bySub.email = false, samlLinkBoundSub, ""
	if o := live(bySub); o.sessionUser != samlLinkBoundID {
		f.Fatalf("liveness: subject login did not reach the bound account: %+v", o)
	}
	untrusted := base
	untrusted.trust = false
	if o := live(untrusted); o.sessions != 0 {
		f.Fatalf("liveness: untrusted email minted a session: %+v", o)
	}

	f.Fuzz(func(t *testing.T, trust bool, sub, email, rowProvider string, rowExpires int64,
		extSel uint8, victimLive bool, stateSel uint8, relay string) {
		in := samlLinkIn{trust: trust, sub: sub, email: email, rowProvider: rowProvider, rowExpires: rowExpires,
			victimExt: samlLinkExts(extSel, sub), victimLive: victimLive,
			victimState: samlLinkStates[int(stateSel)%len(samlLinkStates)]}
		samlLinkClamp(&in)
		var obs samlLinkObs
		fuzzutil.Guard(t.Fatalf, "CompleteSAML", func() { obs, _ = samlLinkRun(in, relay) })
		if msg := samlLinkVerdict(in, relay, obs); msg != "" {
			t.Fatalf("%s\ninput: %+v relay=%q\nobserved: %+v", msg, in, relay, obs)
		}
	})
}

// TestSAMLLinkOracle_RedProof: the oracle is silent on the correct logins and on
// refusals, and names every planted violation.
func TestSAMLLinkOracle_RedProof(t *testing.T) {
	base := samlLinkIn{trust: true, sub: "s", email: samlLinkVictimEm, rowProvider: samlLinkProvider, rowExpires: 300,
		victimLive: true, victimState: AccountActive}
	ok := samlLinkObs{sessions: 1, sessionUser: samlLinkVictimID, parseIDs: []string{samlLinkNonce},
		consumed: []string{samlLinkRelay}, claims: []samlLinkClaim{{samlLinkVictimID, "sso:corp:s"}}}
	if msg := samlLinkVerdict(base, samlLinkRelay, ok); msg != "" {
		t.Fatalf("oracle rejects the correct email-claim login: %s", msg)
	}
	if msg := samlLinkVerdict(base, samlLinkRelay, samlLinkObs{}); msg != "" {
		t.Fatalf("oracle flags a refused login: %s", msg)
	}
	for name, mut := range map[string]func(*samlLinkIn, *string, *samlLinkObs){
		"untrusted email logs in":   func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.trust = false },
		"other provider's account":  func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.victimExt = "sso:other:x" },
		"suspended account":         func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.victimState = AccountSuspended },
		"inactive account":          func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.victimLive = false },
		"expired state":             func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.rowExpires = -1 },
		"state of another provider": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.rowProvider = "other" },
		"relay never issued":        func(_ *samlLinkIn, r *string, _ *samlLinkObs) { *r = "x" },
		"relay consumed twice":      func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.consumed = []string{samlLinkRelay, samlLinkRelay} },
		"InResponseTo not bound":    func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.parseIDs = nil },
		"email mismatch":            func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.email = "VICTIM@x.io" },
		"two sessions":              func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.sessions = 2 },
		"unknown user":              func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.sessionUser = 99 },
		"claim of someone else": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.claims = []samlLinkClaim{{samlLinkBoundID, "sso:corp:s"}}
		},
		"claim stamps another scheme": func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.claims[0].ext = "sso:other:s" },
		"claim without email route": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.trust, in.victimExt = false, "sso:corp:s" // logged in by subject, yet a claim write happened
		},
	} {
		in, relay, obs := base, samlLinkRelay, ok
		obs.claims = slices.Clone(ok.claims)
		mut(&in, &relay, &obs)
		if samlLinkVerdict(in, relay, obs) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}

	// Claim writes on a refused login (no session): resolveSSOUser re-reads the row
	// and refuses a wrong claim, so these are the shapes the real code produces.
	refused := samlLinkObs{parseIDs: []string{samlLinkNonce}, consumed: []string{samlLinkRelay},
		claims: []samlLinkClaim{{samlLinkVictimID, "sso:corp:s"}}}
	if msg := samlLinkVerdict(base, samlLinkRelay, refused); msg != "" {
		t.Fatalf("oracle flags a correct claim on a refused login (suspended account case): %s", msg)
	}
	for name, mut := range map[string]func(*samlLinkIn, *string, *samlLinkObs){
		"wrong-scope claim on refused login": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.claims = []samlLinkClaim{{samlLinkVictimID, "sso:other:s"}}
		},
		"claim of another account on refused login": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.claims = []samlLinkClaim{{samlLinkBoundID, "sso:corp:s"}}
		},
		"claim with untrusted email, refused": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.trust = false },
		"claim from expired state":            func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.rowExpires = -1 },
		"claim from another provider's state": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.rowProvider = "other" },
		"claim for relay never issued":        func(_ *samlLinkIn, r *string, _ *samlLinkObs) { *r = "x" },
		"claim without bound InResponseTo":    func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.parseIDs = nil },
		"claim over an already federated account": func(in *samlLinkIn, _ *string, _ *samlLinkObs) {
			in.victimExt = "sso:corp:old"
		},
		"claim for a different email": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.email = "VICTIM@x.io" },
		"two claims": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.claims = append(o.claims, o.claims[0])
		},
	} {
		in, relay, obs := base, samlLinkRelay, refused
		obs.claims = slices.Clone(refused.claims)
		mut(&in, &relay, &obs)
		if samlLinkVerdict(in, relay, obs) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}

	// A session for a blank or unknown account state fails closed in production.
	for _, st := range []string{"", "bogus"} {
		in := base
		in.victimState = st
		if samlLinkVerdict(in, samlLinkRelay, ok) == "" {
			t.Errorf("oracle missed a session for account state %q", st)
		}
	}
}

// TestSAMLLinkSeeds_Behaviour pins what the world does for the seed shapes, so a
// green fuzz run cannot be an artefact of every login being refused.
func TestSAMLLinkSeeds_Behaviour(t *testing.T) {
	base := samlLinkIn{trust: true, sub: "new-sub", email: samlLinkVictimEm, rowProvider: samlLinkProvider, rowExpires: 300,
		victimLive: true, victimState: AccountActive}
	for name, c := range map[string]struct {
		mut    func(*samlLinkIn)
		user   uint
		claims int
	}{
		"trusted email links":          {func(*samlLinkIn) {}, samlLinkVictimID, 1},
		"untrusted email":              {func(in *samlLinkIn) { in.trust = false }, 0, 0},
		"bound to another provider":    {func(in *samlLinkIn) { in.victimExt = "sso:other:v" }, 0, 0},
		"bare scim id, trusted":        {func(in *samlLinkIn) { in.victimExt = "scim-ext-1" }, samlLinkVictimID, 0},
		"expired state":                {func(in *samlLinkIn) { in.rowExpires = -1 }, 0, 0},
		"state of another provider":    {func(in *samlLinkIn) { in.rowProvider = "other" }, 0, 0},
		"suspended":                    {func(in *samlLinkIn) { in.victimState = AccountSuspended }, 0, 1}, // claimed before the login gate (main behaviour)
		"subject names the bound user": {func(in *samlLinkIn) { in.trust, in.sub, in.email = false, samlLinkBoundSub, "" }, samlLinkBoundID, 0},
	} {
		in := base
		c.mut(&in)
		obs, _ := samlLinkRun(in, samlLinkRelay)
		if obs.sessionUser != c.user {
			t.Errorf("%s: session for user %d, want %d", name, obs.sessionUser, c.user)
		}
		if len(obs.claims) != c.claims {
			t.Errorf("%s: %d claim writes, want %d: %+v", name, len(obs.claims), c.claims, obs.claims)
		}
		if msg := samlLinkVerdict(in, samlLinkRelay, obs); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
}
