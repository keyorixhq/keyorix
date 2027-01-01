package core

// EM-5 target: the glue in KeyorixCore.CompleteSAML between a validated assertion
// and the Keyorix account it logs in: login-state consumption, the InResponseTo
// binding, resolveSSOUser's owner lookup and email-claim binding, and the login
// gates before a session is minted.
//
// Inventory. The ACS handler passes the RelayState and the request to CompleteSAML.
// The SAML library (signature, audience, time) is covered by the internal/saml
// targets and is replaced here by a stub that returns an assertion the harness
// chose: the assertion is "validated" by construction, so everything this target
// finds is in keyorix's own code. The assertion's subject and email are fuzzed
// (an IdP controls both), as are the state row (provider, expiry), the provider's
// TrustAssertedEmail opt-in and the shape of the account an email could match:
// no SSO owner (never federated, bare SCIM external id), owned through the
// recorded sso_provider/sso_subject columns or through a legacy
// "sso:<provider>:<subject>" external id, by this provider and this subject, this
// provider and another subject, this provider subject-less, or ANOTHER provider;
// suspended, inactive.
//
// Oracle (specification, not a copy of resolveSSOUser; INFOSEC-SSO-BINDING-1, D1:
// the SSO subject is the identity). The SSO owner of an account is its recorded
// (sso_provider, sso_subject) when sso_provider is set, else the legacy external id
// "sso:<provider>:<subject>", else none (a bare SCIM external id names no owner).
// A session minted for user U implies ALL of:
//   - the state row named this provider and had not expired, and the stub saw
//     exactly the AuthnRequest ID stored with that row as the only acceptable
//     InResponseTo (a replayed or cross-request assertion cannot be matched);
//   - U is active and its account state is one that allows login (active,
//     pending_first_login, password_reset_required; blank and unknown fail closed);
//   - U is the account the assertion's identity owns: U's owner is exactly (this
//     provider, the non-empty subject), OR the provider trusts asserted emails, the
//     asserted email equals U's email exactly, and U had no owner or this provider's
//     subject-less owner; an account owned by another provider or by another
//     subject of this provider is never entered;
//   - a session reached by email for an account the identity did not already own
//     follows a bind of U to (this provider, subject): the email is used once.
// The only write is that bind (SetUserSSOOwnerIfMatches), checked on EVERY outcome,
// refused logins included: at most one, only for the account owning the asserted
// trusted email when it had no owner (or this provider's subject-less owner and the
// assertion carries a subject), only when the subject names no other account, from a
// valid login state; conditional on the state read; recording (this provider,
// subject) and external id "sso:<this provider>:<subject>" when the external id was
// empty or an sso: value, otherwise the bare SCIM external id unchanged; with its
// auth.sso_linked row. An account that may not sign in (inactive, or a suspended,
// deprovisioned, blank or unknown state) is never bound (SSO-SUSPENDED-LINK-1): an
// unowned one is refused with exactly SSOMsgNoAccountMatches, the unknown-identity
// text, and an auth.sso_login_refused row. A login refused because the
// matched account is owned by another identity answers exactly
// SSOMsgNoAccountMatches and writes an auth.sso_bound_elsewhere_refused row. With
// AutoProvision off, no account may be created, so any session is for an existing
// account.
//
// Not covered: the real SAML parser and storage (MockStorage with canned rows; the
// email match is exact here, fold equivalence is FuzzDomainAllowlistAgreesWithFold),
// auto-provisioning, group/role reconciliation, the administrator-tier refusal (the
// victim holds no role), lockout, the password-expiry gate, concurrency between
// replicas (the bind's compare-and-set sees one goroutine).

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
	"github.com/keyorixhq/keyorix/internal/core/storage"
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
	samlLinkBoundEm  = "bound@x.io"
	samlLinkBoundSub = "bound-sub"
)

var samlLinkNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type samlLinkIn struct {
	trust       bool
	sub, email  string
	rowProvider string // provider of the stored login state
	rowExpires  int64  // seconds after samlLinkNow
	victimExt   string // initial external_id of the account owning samlLinkVictimEm
	victimProv  string // initial sso_provider of that account
	victimSubj  string // initial sso_subject of that account
	victimLive  bool   // IsActive
	victimState string // account state
}

// samlLinkObs is what the fake world saw while CompleteSAML ran.
type samlLinkObs struct {
	sessionUser uint // 0: none minted
	sessions    int
	binds       []samlLinkBind
	audits      []string // event types of the audit rows written
	errText     string
	parseIDs    []string
	consumed    []string
}

type samlLinkBind struct {
	id       uint
	from, to storage.SSOOwnerBinding
}

// samlLinkVictim returns the victim's initial (external_id, sso_provider,
// sso_subject) for selector sel. A shape that would make the victim own the bound
// account's identity (two owners of one identity: the unique indexes forbid it)
// uses "victim-sub" instead of the assertion's subject.
func samlLinkVictim(sel uint8, sub string) (ext, prov, subj string) {
	if sub == samlLinkBoundSub {
		sub = "victim-sub"
	}
	const corp = samlLinkProvider
	switch sel % 12 {
	case 0:
		return "", "", "" // never federated
	case 1:
		return "sso:" + corp + ":victim-sub", "", "" // legacy: this provider, another subject
	case 2:
		return "sso:other:victim-sub", "", "" // legacy: another provider
	case 3:
		return "scim-ext-1", "", "" // bare SCIM external id: no owner
	case 4:
		return "sso:" + corp + ":", "", "" // legacy subject-less binding
	case 5:
		return "sso:" + corp + ":" + sub, "", "" // legacy: bound to this very subject
	case 6:
		return "sso:" + corp + ":victim-sub", corp, "victim-sub" // recorded: this provider, another subject
	case 7:
		return "sso:other:victim-sub", "other", "victim-sub" // recorded: another provider
	case 8:
		return "scim-ext-1", corp, sub // SCIM account bound to this very subject
	case 9:
		return "scim-ext-1", "other", "x" // SCIM account bound to another provider
	case 10:
		return "sso:" + corp + ":", corp, "" // recorded subject-less binding
	default:
		// The legacy external id names this identity, the recorded owner is
		// another provider: the recorded owner wins.
		return "sso:" + corp + ":" + sub, "other", "x"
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
			AccountState: in.victimState, ExternalID: in.victimExt, SSOProvider: in.victimProv, SSOSubject: in.victimSubj}
	}
	boundExt := "sso:" + samlLinkProvider + ":" + samlLinkBoundSub
	bound := func() *models.User {
		return &models.User{ID: samlLinkBoundID, Email: samlLinkBoundEm, IsActive: true, AccountState: AccountActive,
			ExternalID: boundExt, SSOProvider: samlLinkProvider, SSOSubject: samlLinkBoundSub}
	}
	live := victim() // GetUser's view: what a re-read after the bind sees
	store.On("GetUserBySSOOwner", mock.Anything, samlLinkProvider, samlLinkBoundSub).Return(bound(), nil)
	if in.victimProv != "" && in.victimSubj != "" {
		store.On("GetUserBySSOOwner", mock.Anything, in.victimProv, in.victimSubj).Return(victim(), nil)
	}
	store.On("GetUserBySSOOwner", mock.Anything, mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound())
	store.On("GetUserByExternalID", mock.Anything, boundExt).Return(bound(), nil)
	if in.victimExt != "" && in.victimExt != boundExt {
		store.On("GetUserByExternalID", mock.Anything, in.victimExt).Return(victim(), nil)
	}
	store.On("GetUserByExternalID", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound())
	store.On("GetUserByEmail", mock.Anything, samlLinkVictimEm).Return(victim(), nil)
	store.On("GetUserByEmail", mock.Anything, samlLinkBoundEm).Return(bound(), nil)
	store.On("GetUserByEmail", mock.Anything, mock.Anything).Return((*models.User)(nil), userNotFound())
	// The victim holds no role, so the administrator-tier refusal of the email
	// bind (refuseSSOEmailLinkOfAdmin) lets the bind proceed.
	store.On("GetUserRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
	store.On("GetUserGroupRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
	store.On("GetUser", mock.Anything, samlLinkVictimID).Return(live, nil).Maybe()
	store.On("GetUser", mock.Anything, samlLinkBoundID).Return(bound(), nil).Maybe()
	// The bind is a compare-and-set on the victim's live row.
	var cas *mock.Call
	cas = store.On("SetUserSSOOwnerIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		b := samlLinkBind{id: a.Get(1).(uint), from: a.Get(2).(storage.SSOOwnerBinding), to: a.Get(3).(storage.SSOOwnerBinding)}
		obs.binds = append(obs.binds, b)
		matched := b.id == samlLinkVictimID &&
			b.from == storage.SSOOwnerBinding{Provider: live.SSOProvider, Subject: live.SSOSubject, ExternalID: live.ExternalID}
		if matched {
			live.SSOProvider, live.SSOSubject, live.ExternalID = b.to.Provider, b.to.Subject, b.to.ExternalID
		}
		cas.ReturnArguments = mock.Arguments{matched, nil}
	}).Return(false, nil).Maybe()
	store.On("CreateSession", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.sessions++
		obs.sessionUser = a.Get(1).(*models.Session).UserID
	}).Return(&models.Session{ID: 1, SessionToken: "tok"}, nil).Maybe()
	// A SCIM-owned account in pending_first_login completes its first login here.
	store.On("SetAccountStateIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Maybe()
	store.On("UpdateLastLogin", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		if ev, ok := a.Get(1).(*models.AuditEvent); ok && ev != nil {
			obs.audits = append(obs.audits, ev.EventType)
		}
	}).Return(nil).Maybe()

	_, _, _, err = c.CompleteSAML(context.Background(), samlLinkProvider,
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil), relay, "ua", "203.0.113.9")
	if err != nil {
		obs.errText = err.Error()
	}
	obs.parseIDs = stub.gotRequestIDs
	return obs, err
}

// samlLinkOwner is an account's SSO owner as the specification defines it; set is
// false for an account no SSO identity owns. A legacy external id of another
// provider is recorded with provider "<another>".
type samlLinkOwner struct {
	set        bool
	prov, subj string
}

func samlLinkOwnerOf(ext, prov, subj string) samlLinkOwner {
	if prov != "" {
		return samlLinkOwner{true, prov, subj}
	}
	rest, ok := strings.CutPrefix(ext, "sso:")
	if !ok {
		return samlLinkOwner{}
	}
	if s, ok := strings.CutPrefix(rest, samlLinkProvider+":"); ok {
		return samlLinkOwner{true, samlLinkProvider, s}
	}
	return samlLinkOwner{true, "<another>", ""}
}

// bindable reports whether an email match may bind an account with owner o to the
// subject sub: no owner, or this provider's subject-less owner gaining a subject.
func (o samlLinkOwner) bindable(sub string) bool {
	return !o.set || (o.prov == samlLinkProvider && o.subj == "" && sub != "")
}

// enteredByEmail reports whether an email match may enter an account with owner o
// for an assertion with subject sub (binding it when it is not already owned).
func (o samlLinkOwner) enteredByEmail(sub string) bool {
	return !o.set || (o.prov == samlLinkProvider && (o.subj == "" || o.subj == sub))
}

func (o samlLinkOwner) is(sub string) bool {
	return o.set && o.prov == samlLinkProvider && o.subj == sub
}

// samlLinkVictimMaySignIn is the login gate as the specification states it: an
// active account in a state that may sign in; a blank or unknown state fails closed.
func samlLinkVictimMaySignIn(in samlLinkIn) bool {
	return in.victimLive && slices.Contains([]string{AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired},
		strings.TrimSpace(in.victimState))
}

// samlLinkVerdict is the oracle; "" means no violation. relay is the callback's
// RelayState.
func samlLinkVerdict(in samlLinkIn, relay string, obs samlLinkObs) string {
	victimOwner := samlLinkOwnerOf(in.victimExt, in.victimProv, in.victimSubj)
	boundOwner := samlLinkOwner{true, samlLinkProvider, samlLinkBoundSub}
	validState := relay == samlLinkRelay && in.rowProvider == samlLinkProvider && in.rowExpires >= 0 &&
		slices.Equal(obs.parseIDs, []string{samlLinkNonce})
	// Does the subject name an account (owner lookup, or a legacy external id)?
	victimLegacyNamed := in.sub != "" && in.victimExt == "sso:"+samlLinkProvider+":"+in.sub
	subjectNamesVictim := in.sub != "" && (victimOwner.is(in.sub) || victimLegacyNamed)
	subjectNamesBound := in.sub != "" && boundOwner.is(in.sub)

	// The bind is checked on every outcome: resolveSSOUser refuses a login whose
	// re-read does not show the identity as owner, so a wrong bind usually ends in a
	// refusal and no session. At most one bind is allowed, and never onto an account
	// that may not sign in (SSO-SUSPENDED-LINK-1; main bound it before the login gate
	// refused it, leaving the identity bound to a suspended account).
	if len(obs.binds) > 1 {
		return "more than one SSO owner bind for one assertion"
	}
	for _, b := range obs.binds {
		if b.id != samlLinkVictimID || !validState || !in.trust || in.email != samlLinkVictimEm ||
			!victimOwner.bindable(in.sub) || subjectNamesBound {
			return "SSO owner bound outside the verified-email route of an unowned account"
		}
		if !samlLinkVictimMaySignIn(in) {
			return "SSO owner bound to an account that may not sign in"
		}
		if b.from != (storage.SSOOwnerBinding{Provider: in.victimProv, Subject: in.victimSubj, ExternalID: in.victimExt}) {
			return "SSO owner bind not conditional on the state it read"
		}
		wantExt := in.victimExt
		if wantExt == "" || strings.HasPrefix(wantExt, "sso:") {
			wantExt = "sso:" + samlLinkProvider + ":" + in.sub
		}
		if b.to != (storage.SSOOwnerBinding{Provider: samlLinkProvider, Subject: in.sub, ExternalID: wantExt}) {
			return "SSO owner bind records another owner than (this provider, the assertion's subject), " +
				"or rewrites a SCIM external id"
		}
		if !slices.Contains(obs.audits, EventSSOLinked) {
			return "SSO owner bound without its auth.sso_linked row"
		}
	}
	if obs.sessions == 0 && obs.sessionUser == 0 {
		// An assertion with no subject and no email once blanks are trimmed is refused
		// before any account is looked up, whatever the stored bindings say. It is only
		// parsed after the login state is accepted: a callback whose state is refused
		// (unknown relay, other provider, expired) never reaches the assertion.
		if len(obs.parseIDs) > 0 && strings.TrimSpace(in.sub) == "" && strings.TrimSpace(in.email) == "" {
			if !strings.Contains(obs.errText, "carried no subject or email") {
				return "an assertion with neither subject nor email refused with another text: " + obs.errText
			}
			return ""
		}
		// No login. A refusal because the matched account is owned by another
		// identity names no account to the browser and is audited.
		victimElsewhere := validState && in.trust && in.email == samlLinkVictimEm && !subjectNamesBound &&
			!subjectNamesVictim && !victimOwner.enteredByEmail(in.sub)
		boundElsewhere := validState && in.trust && in.email == samlLinkBoundEm && !subjectNamesBound &&
			!subjectNamesVictim && !boundOwner.enteredByEmail(in.sub)
		legacyElsewhere := validState && victimLegacyNamed && !victimOwner.is(in.sub)
		// An unowned account that may not sign in, matched by its verified email, is
		// refused as if no account held the address, and the attempt is audited.
		victimInactive := validState && in.trust && in.email == samlLinkVictimEm && strings.TrimSpace(in.sub) != "" &&
			!victimOwner.set && !subjectNamesBound && !samlLinkVictimMaySignIn(in)
		if victimInactive {
			if obs.errText != SSOMsgNoAccountMatches {
				return "email link of an account that may not sign in refused with another text than the unknown-identity one: " + obs.errText
			}
			if !slices.Contains(obs.audits, EventSSOLoginRefused) {
				return "email link of an account that may not sign in refused without its audit row"
			}
		}
		if victimElsewhere || boundElsewhere || legacyElsewhere {
			if obs.errText != SSOMsgNoAccountMatches {
				return "login to an account owned by another SSO identity refused with another text: " + obs.errText
			}
			if !slices.Contains(obs.audits, EventSSOBoundElsewhereRefused) {
				return "login to an account owned by another SSO identity refused without its audit row"
			}
		}
		return ""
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
	var owner samlLinkOwner
	var email string
	switch obs.sessionUser {
	case samlLinkVictimID:
		owner, email = victimOwner, samlLinkVictimEm
		if !samlLinkVictimMaySignIn(in) {
			return "session minted for a suspended or inactive account"
		}
	case samlLinkBoundID:
		owner, email = boundOwner, samlLinkBoundEm
	default:
		return "session minted for an account that does not exist in the world"
	}
	bySubject := in.sub != "" && owner.is(in.sub)
	byEmail := in.trust && in.email != "" && in.email == email && owner.enteredByEmail(in.sub)
	if !bySubject && !byEmail {
		return "session minted for an account the assertion's identity does not own (subject " +
			"and trusted-email routes both fail)"
	}
	if !owner.is(in.sub) && (len(obs.binds) != 1 || obs.binds[0].id != obs.sessionUser) {
		return "session minted by email without binding the account to the identity (the email stays the identity)"
	}
	for _, b := range obs.binds {
		if b.id != obs.sessionUser {
			return "SSO owner bound outside the verified-email route of an unowned account"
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
	const corp, v, b = samlLinkProvider, samlLinkVictimEm, samlLinkBoundEm
	for _, s := range []seed{
		{false, samlLinkBoundSub, "", corp, 300, 0, true, 0, samlLinkRelay}, // subject login, bound account
		{true, "new-sub", v, corp, 300, 0, true, 0, samlLinkRelay},          // trusted email binds never-federated account
		{false, "new-sub", v, corp, 300, 0, true, 0, samlLinkRelay},         // untrusted email: refused
		{true, "new-sub", v, corp, 300, 2, true, 0, samlLinkRelay},          // account bound to ANOTHER provider
		{true, "", v, corp, 300, 0, true, 0, samlLinkRelay},                 // subject-less assertion
		// INFOSEC-SSO-BINDING-1: a bare SCIM external id names no owner, so the email binds it once.
		{true, "new-sub", v, corp, 300, 3, true, 0, samlLinkRelay},
		// INFOSEC-SSO-BINDING-1: another subject of the same provider is now refused.
		{true, "new-sub", v, corp, 300, 1, true, 0, samlLinkRelay},
		{true, "new-sub", "VICTIM@x.io", corp, 300, 0, true, 0, samlLinkRelay}, // case variant, exact store
		{true, "new-sub", v + " ", corp, 300, 0, true, 0, samlLinkRelay},       // trailing blank
		{true, "new-sub", v, corp, -5, 0, true, 0, samlLinkRelay},              // expired state
		{true, "new-sub", v, "other", 300, 0, true, 0, samlLinkRelay},          // state of another provider
		{true, "new-sub", v, corp, 300, 0, true, 0, "relay-other"},             // relay state never issued
		{true, "new-sub", v, corp, 300, 0, true, 1, samlLinkRelay},             // suspended
		{true, "new-sub", v, corp, 300, 0, false, 0, samlLinkRelay},            // inactive
		{true, "new-sub", v, corp, 300, 0, true, 2, samlLinkRelay},             // deprovisioned
		{true, samlLinkBoundSub, b, corp, 300, 0, true, 0, samlLinkRelay},      // consistent identity
		{true, samlLinkBoundSub, v, corp, 300, 0, true, 0, samlLinkRelay},      // subject of one account, email of another
		{true, "new-sub", v, corp, 300, 4, true, 0, samlLinkRelay},             // legacy subject-less binding gains a subject
		{true, "", v, corp, 300, 4, true, 0, samlLinkRelay},                    // subject-less login of a subject-less binding
		{false, "new-sub", v, corp, 300, 5, true, 0, samlLinkRelay},            // legacy owner, subject route
		{true, "new-sub", v, corp, 300, 6, true, 0, samlLinkRelay},             // recorded owner: another subject
		{true, "new-sub", v, corp, 300, 7, true, 0, samlLinkRelay},             // recorded owner: another provider
		{false, "new-sub", v, corp, 300, 8, true, 0, samlLinkRelay},            // SCIM account bound to this subject
		{true, "new-sub", v, corp, 300, 9, true, 0, samlLinkRelay},             // SCIM account bound to another provider
		{true, "new-sub", v, corp, 300, 10, true, 0, samlLinkRelay},            // recorded subject-less binding gains a subject
		{true, "new-sub", v, corp, 300, 11, true, 0, samlLinkRelay},            // legacy id names the subject, recorded owner differs
		{true, "new-sub", b, corp, 300, 0, true, 0, samlLinkRelay},             // email of the bound account, another subject
		{false, " ", " ", corp, 300, 11, true, 0, samlLinkRelay},               // blank subject and email: refused before any lookup
		{false, "", "", corp, 300, 11, true, 0, "0"},                           // blank assertion, relay never issued: the state is refused first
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
	if o := live(base); o.sessionUser != samlLinkVictimID || len(o.binds) != 1 {
		f.Fatalf("liveness: trusted email did not bind and log in the victim: %+v", o)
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
			victimLive: victimLive, victimState: samlLinkStates[int(stateSel)%len(samlLinkStates)]}
		in.victimExt, in.victimProv, in.victimSubj = samlLinkVictim(extSel, sub)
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
	bindS := samlLinkBind{id: samlLinkVictimID, to: storage.SSOOwnerBinding{Provider: "corp", Subject: "s", ExternalID: "sso:corp:s"}}
	ok := samlLinkObs{sessions: 1, sessionUser: samlLinkVictimID, parseIDs: []string{samlLinkNonce},
		consumed: []string{samlLinkRelay}, binds: []samlLinkBind{bindS}, audits: []string{EventSSOLinked}}
	if msg := samlLinkVerdict(base, samlLinkRelay, ok); msg != "" {
		t.Fatalf("oracle rejects the correct email-bind login: %s", msg)
	}
	if msg := samlLinkVerdict(base, samlLinkRelay, samlLinkObs{}); msg != "" {
		t.Fatalf("oracle flags a refused login: %s", msg)
	}
	// Correct shapes of the other routes.
	scim := base
	scim.victimExt = "scim-ext-1"
	scimOK := ok
	scimOK.binds = []samlLinkBind{{id: samlLinkVictimID, from: storage.SSOOwnerBinding{ExternalID: "scim-ext-1"},
		to: storage.SSOOwnerBinding{Provider: "corp", Subject: "s", ExternalID: "scim-ext-1"}}}
	if msg := samlLinkVerdict(scim, samlLinkRelay, scimOK); msg != "" {
		t.Fatalf("oracle rejects the correct bind of a SCIM account: %s", msg)
	}
	subjectless := base
	subjectless.victimExt = "sso:corp:"
	subjectlessOK := ok
	subjectlessOK.binds = []samlLinkBind{{id: samlLinkVictimID, from: storage.SSOOwnerBinding{ExternalID: "sso:corp:"},
		to: bindS.to}}
	if msg := samlLinkVerdict(subjectless, samlLinkRelay, subjectlessOK); msg != "" {
		t.Fatalf("oracle rejects a subject-less binding gaining its subject: %s", msg)
	}
	owned := base
	owned.trust, owned.victimExt, owned.victimProv, owned.victimSubj = false, "scim-ext-1", "corp", "s"
	ownedOK := ok
	ownedOK.binds, ownedOK.audits = nil, nil
	if msg := samlLinkVerdict(owned, samlLinkRelay, ownedOK); msg != "" {
		t.Fatalf("oracle rejects a login by the recorded owner: %s", msg)
	}
	elsewhere := base
	elsewhere.victimExt = "sso:other:x"
	refusedElsewhere := samlLinkObs{parseIDs: []string{samlLinkNonce}, consumed: []string{samlLinkRelay},
		errText: SSOMsgNoAccountMatches, audits: []string{EventSSOBoundElsewhereRefused}}
	if msg := samlLinkVerdict(elsewhere, samlLinkRelay, refusedElsewhere); msg != "" {
		t.Fatalf("oracle flags the correct bound-elsewhere refusal: %s", msg)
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
		"bind of someone else": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.binds = []samlLinkBind{{id: samlLinkBoundID, to: bindS.to}}
		},
		"bind records another provider": func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.binds[0].to.Provider = "other" },
		"bind records another subject":  func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.binds[0].to.Subject = "t" },
		"bind stamps another scheme":    func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.binds[0].to.ExternalID = "sso:other:s" },
		"bind not conditional":          func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.binds[0].from.ExternalID = "zzz" },
		"bind without its audit row":    func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.audits = nil },
		"bind rewrites a SCIM external id": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.victimExt = "scim-ext-1"
			o.binds[0].from.ExternalID = "scim-ext-1"
		},
		"bind without email route": func(in *samlLinkIn, _ *string, _ *samlLinkObs) {
			in.trust, in.victimExt = false, "sso:corp:s" // logged in by subject, yet a bind happened
		},
		"session by email without a bind": func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.binds, o.audits = nil, nil },
		"session for another subject of this provider": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.victimExt = "sso:corp:old"
			o.binds, o.audits = nil, nil
		},
		"session for a recorded owner of another provider": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.victimExt, in.victimProv, in.victimSubj = "scim-ext-1", "other", "x"
			o.binds, o.audits = nil, nil
		},
		"session over a legacy id the recorded owner contradicts": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.trust, in.victimExt, in.victimProv, in.victimSubj = false, "sso:corp:s", "other", "x"
			o.binds, o.audits = nil, nil
		},
	} {
		in, relay, obs := base, samlLinkRelay, ok
		obs.binds = slices.Clone(ok.binds)
		obs.audits = slices.Clone(ok.audits)
		mut(&in, &relay, &obs)
		if samlLinkVerdict(in, relay, obs) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}

	// Binds on a refused login (no session): resolveSSOUser re-reads the row and
	// refuses a wrong bind, so these are the shapes the real code produces.
	refused := samlLinkObs{parseIDs: []string{samlLinkNonce}, consumed: []string{samlLinkRelay},
		binds: []samlLinkBind{bindS}, audits: []string{EventSSOLinked}}
	if msg := samlLinkVerdict(base, samlLinkRelay, refused); msg != "" {
		t.Fatalf("oracle flags a correct bind on a refused login: %s", msg)
	}
	// The refusal main gave an unowned suspended or inactive account: bound, then
	// refused with the generic text. SSO-SUSPENDED-LINK-1 forbids both halves.
	mainInactive := samlLinkObs{parseIDs: []string{samlLinkNonce}, consumed: []string{samlLinkRelay},
		binds: []samlLinkBind{bindS}, audits: []string{EventSSOLinked}, errText: "account suspended"}
	fixedInactive := samlLinkObs{parseIDs: []string{samlLinkNonce}, consumed: []string{samlLinkRelay},
		errText: SSOMsgNoAccountMatches, audits: []string{EventSSOLoginRefused}}
	for name, mut := range map[string]func(*samlLinkIn){
		"suspended": func(in *samlLinkIn) { in.victimState = AccountSuspended },
		"inactive":  func(in *samlLinkIn) { in.victimLive = false },
		"blank":     func(in *samlLinkIn) { in.victimState = "" },
	} {
		in := base
		mut(&in)
		if msg := samlLinkVerdict(in, samlLinkRelay, fixedInactive); msg != "" {
			t.Errorf("oracle flags the correct refusal of a %s account: %s", name, msg)
		}
		if samlLinkVerdict(in, samlLinkRelay, mainInactive) == "" {
			t.Errorf("oracle missed planted violation: %s account bound then refused", name)
		}
		noBind := mainInactive
		noBind.binds, noBind.audits = nil, []string{EventSSOLoginRefused}
		if samlLinkVerdict(in, samlLinkRelay, noBind) == "" {
			t.Errorf("oracle missed planted violation: %s account refused with another text than the unknown one", name)
		}
		noRow := fixedInactive
		noRow.audits = nil
		if samlLinkVerdict(in, samlLinkRelay, noRow) == "" {
			t.Errorf("oracle missed planted violation: %s account refused without its audit row", name)
		}
	}
	for name, mut := range map[string]func(*samlLinkIn, *string, *samlLinkObs){
		"wrong-provider bind on refused login": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.binds[0].to.Provider = "other"
		},
		"bind of another account on refused login": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.binds[0].id = samlLinkBoundID
		},
		"bind with untrusted email, refused": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.trust = false },
		"bind from expired state":            func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.rowExpires = -1 },
		"bind from another provider's state": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.rowProvider = "other" },
		"bind for relay never issued":        func(_ *samlLinkIn, r *string, _ *samlLinkObs) { *r = "x" },
		"bind without bound InResponseTo":    func(_ *samlLinkIn, _ *string, o *samlLinkObs) { o.parseIDs = nil },
		"bind over an already federated account": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.victimExt = "sso:corp:old"
			o.binds[0].from.ExternalID = "sso:corp:old"
		},
		"bind over a recorded owner": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.victimProv, in.victimSubj = "other", "x"
			o.binds[0].from = storage.SSOOwnerBinding{Provider: "other", Subject: "x"}
		},
		"bind while the subject names another account": func(in *samlLinkIn, _ *string, o *samlLinkObs) {
			in.sub = samlLinkBoundSub
			o.binds[0].to.Subject = samlLinkBoundSub
			o.binds[0].to.ExternalID = "sso:corp:" + samlLinkBoundSub
		},
		"bind for a different email": func(in *samlLinkIn, _ *string, _ *samlLinkObs) { in.email = "VICTIM@x.io" },
		"two binds": func(_ *samlLinkIn, _ *string, o *samlLinkObs) {
			o.binds = append(o.binds, o.binds[0])
		},
	} {
		in, relay, obs := base, samlLinkRelay, refused
		obs.binds = slices.Clone(refused.binds)
		obs.audits = slices.Clone(refused.audits)
		mut(&in, &relay, &obs)
		if samlLinkVerdict(in, relay, obs) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}

	// A bound-elsewhere refusal that names the account or is not audited.
	for name, mut := range map[string]func(*samlLinkIn, *samlLinkObs){
		"bound-elsewhere refusal in another text": func(_ *samlLinkIn, o *samlLinkObs) {
			o.errText = "this account is already linked to a different sign-in provider"
		},
		"bound-elsewhere refusal not audited": func(_ *samlLinkIn, o *samlLinkObs) { o.audits = nil },
		"other-subject refusal not audited": func(in *samlLinkIn, o *samlLinkObs) {
			in.victimExt, in.victimProv, in.victimSubj = "sso:corp:old", "corp", "old"
			o.audits = nil
		},
		"contradicted legacy id refusal not audited": func(in *samlLinkIn, o *samlLinkObs) {
			in.trust, in.victimExt, in.victimProv, in.victimSubj = false, "sso:corp:s", "other", "x"
			o.audits = nil
		},
	} {
		in, obs := elsewhere, refusedElsewhere
		obs.audits = slices.Clone(refusedElsewhere.audits)
		mut(&in, &obs)
		if samlLinkVerdict(in, samlLinkRelay, obs) == "" {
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
	shape := func(sel uint8) func(*samlLinkIn) {
		return func(in *samlLinkIn) { in.victimExt, in.victimProv, in.victimSubj = samlLinkVictim(sel, in.sub) }
	}
	for name, c := range map[string]struct {
		mut       func(*samlLinkIn)
		user      uint
		binds     int
		elsewhere bool // refused as owned by another identity (text + audit row)
	}{
		"trusted email binds":       {func(*samlLinkIn) {}, samlLinkVictimID, 1, false},
		"untrusted email":           {func(in *samlLinkIn) { in.trust = false }, 0, 0, false},
		"bound to another provider": {shape(2), 0, 0, true},
		// INFOSEC-SSO-BINDING-1: was a session with no write; a bare SCIM id is no
		// owner, so the email binds the account once and keeps the SCIM id.
		"bare scim id, trusted": {shape(3), samlLinkVictimID, 1, false},
		// INFOSEC-SSO-BINDING-1: was a session; another subject of this provider is refused.
		"same provider, other subject":         {shape(1), 0, 0, true},
		"recorded owner, other subject":        {shape(6), 0, 0, true},
		"recorded owner, another provider":     {shape(7), 0, 0, true},
		"scim account bound elsewhere":         {shape(9), 0, 0, true},
		"legacy id contradicted by the record": {func(in *samlLinkIn) { in.trust = false; shape(11)(in) }, 0, 0, true},
		"legacy subject-less gains a subject":  {shape(4), samlLinkVictimID, 1, false},
		"recorded subject-less gains subject":  {shape(10), samlLinkVictimID, 1, false},
		"subject-less login of subject-less":   {func(in *samlLinkIn) { in.sub = ""; shape(4)(in) }, samlLinkVictimID, 0, false},
		"legacy owner by subject, untrusted":   {func(in *samlLinkIn) { in.trust = false; shape(5)(in) }, samlLinkVictimID, 0, false},
		"recorded owner by subject, untrusted": {func(in *samlLinkIn) { in.trust = false; shape(8)(in) }, samlLinkVictimID, 0, false},
		"bound account's email, other subject": {func(in *samlLinkIn) { in.email = samlLinkBoundEm }, 0, 0, true},
		"expired state":                        {func(in *samlLinkIn) { in.rowExpires = -1 }, 0, 0, false},
		"state of another provider":            {func(in *samlLinkIn) { in.rowProvider = "other" }, 0, 0, false},
		"suspended":                            {func(in *samlLinkIn) { in.victimState = AccountSuspended }, 0, 0, false}, // SSO-SUSPENDED-LINK-1: was 1 bind (bound before the login gate)
		"inactive":                             {func(in *samlLinkIn) { in.victimLive = false }, 0, 0, false},
		"subject names the bound user":         {func(in *samlLinkIn) { in.trust, in.sub, in.email = false, samlLinkBoundSub, "" }, samlLinkBoundID, 0, false},
	} {
		in := base
		c.mut(&in)
		obs, _ := samlLinkRun(in, samlLinkRelay)
		if obs.sessionUser != c.user {
			t.Errorf("%s: session for user %d, want %d (err %q)", name, obs.sessionUser, c.user, obs.errText)
		}
		if len(obs.binds) != c.binds {
			t.Errorf("%s: %d bind writes, want %d: %+v", name, len(obs.binds), c.binds, obs.binds)
		}
		if c.elsewhere && (obs.errText != SSOMsgNoAccountMatches || !slices.Contains(obs.audits, EventSSOBoundElsewhereRefused)) {
			t.Errorf("%s: want the bound-elsewhere refusal, got err %q audits %v", name, obs.errText, obs.audits)
		}
		if msg := samlLinkVerdict(in, samlLinkRelay, obs); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
}
