package core

// EM-7 target: the glue in KeyorixCore.CompleteSSO (OIDC) AFTER the id_token verified:
// resolveSSOUser's subject lookup and verified-email account linking, ensureSSOUser /
// provisionSSOUser (auto-provisioning, domain allowlist, default role), the group and
// role reconciliation from the groups claim, and the login gates before a session is
// minted. Sibling of FuzzCompleteSAMLAccountLinking (SAML glue) and
// FuzzCompleteSSOTokenEndpoint (stops at the subject lookup).
//
// Inventory. The callback passes code and state to CompleteSSO, which consumes the
// state row, exchanges the code at the IdP token endpoint (a loopback fake here), and
// verifies the id_token (signed by the harness key, so the signature, issuer, audience,
// expiry and nonce checks pass by construction: those are the FuzzVerifyIDToken*
// targets). What the harness chooses, because an IdP controls it or an operator sets it:
// the sub and email claims, the email_verified claim (absent, true, false, the strings
// "true"/"false", a number), the groups claim (absent, a list, a bare string, a number),
// the state row (provider, expiry) and the callback state, the provider's AutoProvision
// and GroupSync switches, the provider's insecure_idp_administers_email switch, the
// install's email-domain allowlist, and the shape of the account the email or subject
// could match (never federated, bound to this provider, bound to ANOTHER provider, bare
// SCIM external id, bound to this very subject, subject-less binding, the owner held in
// the sso_provider/sso_subject columns or only in a legacy sso: external id, inactive,
// suspended, deprovisioned, pending first login, blank state).
//
// INFOSEC-SSO-BINDING-1: the SSO subject is the identity (decision D1). The SSO owner of
// an account is its sso_provider/sso_subject columns when sso_provider is set, else a
// legacy external id "sso:<provider>:<subject>", else none (empty or bare SCIM id).
//
// Oracle (specification, not a copy of resolveSSOUser). A session minted for user U
// implies ALL of:
//   - the callback carried the issued state, the state row named this provider and had
//     not expired, and storage was asked to consume exactly that state once;
//   - U is active and its account state allows login (active, pending_first_login,
//     password_reset_required; blank and unknown fail closed);
//   - U is the account the token names and the token's identity owns it: the owner on U
//     is exactly (okta, <sub>), either already or because this login bound an account
//     with no owner (or with okta's subject-less owner) through a verified email (the
//     email_verified claim true, JSON true or the string "true", and the email equal to
//     U's exactly); a subject-less identity names U only through such an email; OR U
//     is the account provisioned for this very login. An account another provider or
//     another okta subject owns is never entered.
// Writes, checked on EVERY outcome, a refusal included:
//   - an owner bind happens at most once, only on the victim account while it has no
//     owner (or okta's subject-less owner, and the token carries a subject), only for a
//     verified exact-email match, recording (okta, <sub>) and external id
//     "sso:okta:<sub>" (a bare SCIM external id stays), from a valid state, and never
//     onto an account that may not sign in (inactive, suspended, deprovisioned, blank
//     or unknown state: SSO-SUSPENDED-LINK-1, as for SAML; main bound it before the
//     login gate refused it);
//   - an account is created only when AutoProvision is on, the state was valid, the
//     email is non-blank, the email_verified claim was not present-and-unverified (an
//     explicit "not verified" drops the email, so nothing is provisioned; an ABSENT
//     claim still provisions: documented in verifyIDToken), the install's domain
//     allowlist (when set) names the email's single-"@" domain, and the token did not
//     name an existing account by subject or by verified email; it is active, owned by
//     (okta, <sub>) with external id "sso:okta:<sub>", and its email of record is the
//     claim's email when verified, and with the claim ABSENT only when the provider sets
//     insecure_idp_administers_email (D7: otherwise none, so an unverified address
//     cannot squat another person's);
//   - a role grant lands only on the logged-in user (or the account created for it),
//     is either the provider's default role to the account created for this login, or
//     a role GroupRoleMap maps from a group the claim asserted, and never an
//     admin-tier role; a group membership lands only in a group the claim asserted by
//     exact name and never in a group that confers admin;
//   - nothing else is written (any storage write method outside the classified set
//     fails the run), and a login refused before the account is established (bad
//     state, no matching account, provisioning off, domain refused, unverified email)
//     leaves no write at all.
// Reconcile writes that land before a LATER refusal are kept by design (class C, see
// CompleteSSO); the oracle checks each of them against the same grant rules.
//
// Reading taken for the task's "provider trust opt-in": SSOProvider.TrustAssertedEmail
// is read only by CompleteSAML (sso.go); on the OIDC path the trust is the id_token's
// email_verified claim. The harness still sets the field on the provider, and the
// oracle ignores it, so a future change that made it matter for OIDC in the strict
// direction stays green and one that made it matter in the loose direction cannot.
//
// Not covered: the real storage (MockStorage with canned rows; the email match is exact
// here, fold equivalence is FuzzDomainAllowlistAgreesWithFold), removals during the
// reconcile (the user holds no group or role at the start), the last-admin guards,
// lockout, the password-expiry gate, concurrency between replicas, the id_token
// signature and claim checks themselves.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"golang.org/x/oauth2"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	ssoProvVictimID  = uint(9)
	ssoProvBoundID   = uint(7)
	ssoProvNewID     = uint(50)
	ssoProvVictimEm  = "victim@x.io"
	ssoProvBoundEm   = "bound@x.io"
	ssoProvBoundSub  = "bound-sub"
	ssoProvDefaultID = uint(3)
	ssoProvAuditorID = uint(11)
	ssoProvAdminID   = uint(10)
	ssoProvEngGroup  = uint(1)
	ssoProvAdmGroup  = uint(2)
)

// ssoProvGroupNames are the group names a claim can assert, indexed by the bits of
// ssoProvIn.groupMask.
var ssoProvGroupNames = []string{"eng", "idp-admins", "g-aud", "g-admin", "unmapped", "  eng  "}

var ssoProvStates = []string{AccountActive, AccountSuspended, AccountDeprovisioned, AccountPendingFirstLogin, ""}

// ssoProvGroupRoleMap is the operator's mapping: an auditor role, and an admin role the
// reconcile must refuse to grant from a group claim. "ghost" does not exist.
var ssoProvGroupRoleMap = map[string]string{"g-aud": "auditor", "g-admin": "system_admin", "g-ghost": "ghost"}

type ssoProvIn struct {
	sub, email string
	verSel     uint8 // email_verified claim: 0 absent, 1 true, 2 false, 3 "true", 4 "false", 5 number 1
	rowProv    string
	rowExp     int64 // seconds after ssoFuzzNow
	state      string
	victimExt  string
	// victimProv/victimSub are the victim's owner columns ("" when its owner, if any,
	// is held only in a legacy sso: external id).
	victimProv, victimSub string
	idpEmail              bool // SSOProvider.IdPAdministersEmail
	victimLive            bool
	victimSt              string
	auto                  bool
	trust                 bool
	domainSel             uint8 // 0 no allowlist, 1 ["x.io"], 2 ["allowed.com"]
	groupSync             bool
	roleMap               bool
	groupMask             uint8
	groupShape            uint8 // 0 absent, 1 list, 2 bare string, 3 number
}

type ssoProvWrite struct{ user, target uint }

// ssoProvBind is one SetUserSSOOwnerIfMatches call.
type ssoProvBind struct {
	id       uint
	from, to storage.SSOOwnerBinding
	applied  bool
}

// ssoProvObs is what the fake world saw while CompleteSSO ran.
type ssoProvObs struct {
	sessions    int
	sessionUser uint
	consumed    []string
	claims      []ssoProvBind
	victimEnd   models.User // the victim row after the run
	creates     []models.User
	roleGrants  []ssoProvWrite // user, role id
	groupAdds   []ssoProvWrite // user, group id
	unclassed   []string       // storage write methods the oracle does not know
}

func ssoProvVerified(sel uint8) bool { return sel == 1 || sel == 3 }

func ssoProvAsserted(in ssoProvIn) []string {
	var out []string
	for i, n := range ssoProvGroupNames {
		if in.groupMask&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// ssoProvStorageReader reports the storage methods that cannot change state.
func ssoProvStorageReader(m string) bool {
	for _, p := range []string{"Get", "List", "Is", "Has", "Count", "Find", "With", "Lock", "RoleSet", "Resolve", "Check", "Lookup"} {
		if strings.HasPrefix(m, p) {
			return true
		}
	}
	return false
}

// ssoProvBenign are the writes every login or refusal may make and the oracle does not
// police (audit rows, the session, the login stamp, the consumed state, the first-login
// state move of a SCIM account); the session and the state are policed separately.
var ssoProvBenign = []string{"LogAuditEvent", "CreateSession", "UpdateLastLogin", "ConsumeSSOLoginState",
	"SetAccountStateIfMatches", "ClearLoginFailures", "ResetFailedLogins", "ClearFailedLogin"}

func ssoProvNotFound() error { return userNotFound() }

func ssoProvRun(t testing.TB, srv string, idp *ssoFuzzIdP, in ssoProvIn) (obs ssoProvObs, err error) {
	t.Helper()
	store := new(MockStorage)
	sk := ssoFuzzKey(t)
	// The id_token the IdP answers with: every verified check passes, the claims below are
	// what the harness chose.
	claims := func(c jwt.MapClaims) {
		c["sub"] = in.sub
		if in.email != "" {
			c["email"] = in.email
		} else {
			delete(c, "email")
		}
		switch in.verSel % 6 {
		case 0:
			delete(c, "email_verified")
		case 1:
			c["email_verified"] = true
		case 2:
			c["email_verified"] = false
		case 3:
			c["email_verified"] = "true"
		case 4:
			c["email_verified"] = "false"
		default:
			c["email_verified"] = 1
		}
		asserted := ssoProvAsserted(in)
		switch in.groupShape % 4 {
		case 1:
			c["groups"] = asserted
		case 2:
			if len(asserted) > 0 {
				c["groups"] = asserted[0]
			} else {
				c["groups"] = ""
			}
		case 3:
			c["groups"] = 7
		}
	}
	idp.set(200, "application/json", ssoFuzzJSON(ssoFuzzMint(t, claims, jwt.SigningMethodES256, sk)))

	p := &SSOProvider{
		Name: "okta", Issuer: ssoFuzzIssuer, ClientID: ssoFuzzClientID,
		HTTPClient: &http.Client{},
		OAuth: &oauth2.Config{
			ClientID: ssoFuzzClientID, ClientSecret: "s3cret",
			Endpoint:    oauth2.Endpoint{AuthURL: ssoFuzzIssuer + "/authorize", TokenURL: srv},
			RedirectURL: "https://keyorix.test/auth/sso/okta/callback", Scopes: []string{"openid", "email"},
		},
		AutoProvision: in.auto, TrustAssertedEmail: in.trust, GroupSync: in.groupSync,
		IdPAdministersEmail: in.idpEmail,
	}
	if in.roleMap {
		p.GroupRoleMap = ssoProvGroupRoleMap
	}
	c := &KeyorixCore{storage: store, now: func() time.Time { return ssoFuzzNow },
		ssoJWKS:      staticResolver{kid: "kid-1", key: &sk.PublicKey},
		ssoProviders: map[string]*SSOProvider{"okta": p}}
	switch in.domainSel % 3 {
	case 1:
		c.SetMembershipDomainAllowlist([]string{"x.io"})
	case 2:
		c.SetMembershipDomainAllowlist([]string{"allowed.com"})
	}

	row := &models.SSOLoginState{Provider: in.rowProv, Nonce: ssoFuzzNonce, ReturnTo: "/dash",
		ExpiresAt: ssoFuzzNow.Add(time.Duration(in.rowExp) * time.Second)}
	store.On("ConsumeSSOLoginState", mock.Anything, ssoFuzzState).Return(row, nil).Once()
	store.On("ConsumeSSOLoginState", mock.Anything, mock.Anything).Return((*models.SSOLoginState)(nil), errors.New("not found"))

	live := &models.User{ID: ssoProvVictimID, Email: ssoProvVictimEm, IsActive: in.victimLive,
		AccountState: in.victimSt, ExternalID: in.victimExt, SSOProvider: in.victimProv, SSOSubject: in.victimSub}
	// victim is a copy of the live row (a bind lands on live; every read sees it).
	victim := func() *models.User { u := *live; return &u }
	bound := func() *models.User {
		return &models.User{ID: ssoProvBoundID, Email: ssoProvBoundEm, IsActive: true, AccountState: AccountActive,
			ExternalID: ssoExternalID("okta", ssoProvBoundSub), SSOProvider: "okta", SSOSubject: ssoProvBoundSub}
	}
	defer func() { obs.victimEnd = *live }()
	eclServe(store, "GetUserBySSOOwner", 3, func(a mock.Arguments) mock.Arguments {
		prov, sub := a.String(1), a.String(2)
		switch {
		case prov == "" || sub == "":
		case prov == "okta" && sub == ssoProvBoundSub:
			return mock.Arguments{bound(), nil}
		case live.SSOProvider == prov && live.SSOSubject == sub:
			return mock.Arguments{victim(), nil}
		}
		return mock.Arguments{nil, ssoProvNotFound()}
	})
	eclServe(store, "GetUserByExternalID", 2, func(a mock.Arguments) mock.Arguments {
		switch ext := a.String(1); {
		case ext == ssoExternalID("okta", ssoProvBoundSub):
			return mock.Arguments{bound(), nil}
		case ext != "" && ext == live.ExternalID:
			return mock.Arguments{victim(), nil}
		}
		return mock.Arguments{nil, ssoProvNotFound()}
	})
	eclServe(store, "SetUserSSOOwnerIfMatches", 5, func(a mock.Arguments) mock.Arguments {
		b := ssoProvBind{id: a.Get(1).(uint), from: a.Get(2).(storage.SSOOwnerBinding), to: a.Get(3).(storage.SSOOwnerBinding)}
		if b.id == ssoProvVictimID && live.SSOProvider == b.from.Provider && live.SSOSubject == b.from.Subject &&
			live.ExternalID == b.from.ExternalID {
			live.SSOProvider, live.SSOSubject, live.ExternalID = b.to.Provider, b.to.Subject, b.to.ExternalID
			b.applied = true
		}
		obs.claims = append(obs.claims, b)
		return mock.Arguments{b.applied, nil}
	})
	eclServe(store, "GetUserByEmail", 2, func(a mock.Arguments) mock.Arguments {
		switch a.String(1) {
		case ssoProvVictimEm:
			return mock.Arguments{victim(), nil}
		case ssoProvBoundEm:
			return mock.Arguments{bound(), nil}
		}
		return mock.Arguments{nil, ssoProvNotFound()}
	})
	store.On("GetUserByUsername", mock.Anything, mock.Anything).Return((*models.User)(nil), ssoProvNotFound())
	// The victim holds no role, so the administrator-tier refusal of the email
	// claim (refuseSSOEmailLinkOfAdmin) lets the claim proceed.
	store.On("GetUserRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
	store.On("GetUserGroupRoleIDsAt", mock.Anything, mock.Anything, mock.Anything).Return([]uint{}, nil).Maybe()
	store.On("GetUser", mock.Anything, ssoProvVictimID).Return(live, nil).Maybe()
	store.On("GetUser", mock.Anything, ssoProvBoundID).Return(bound(), nil).Maybe()
	store.On("GetUser", mock.Anything, ssoProvNewID).Return(&models.User{ID: ssoProvNewID, IsActive: true, AccountState: AccountActive}, nil).Maybe()

	// Account creation: the unique index on the email refuses a duplicate (folded).
	store.On("CreateUser", mock.Anything, mock.MatchedBy(func(u *models.User) bool {
		return strings.EqualFold(u.Email, ssoProvVictimEm) || strings.EqualFold(u.Email, ssoProvBoundEm)
	})).Return((*models.User)(nil), storage.ErrDuplicateEmail).Maybe()
	store.On("CreateUser", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.creates = append(obs.creates, *a.Get(1).(*models.User))
	}).Return(&models.User{ID: ssoProvNewID, IsActive: true, AccountState: AccountActive}, nil).Maybe()
	store.On("GetRoleByName", mock.Anything, "system_viewer").Return(&models.Role{ID: ssoProvDefaultID, Name: "system_viewer"}, nil).Maybe()
	store.On("GetRoleByName", mock.Anything, "auditor").Return(&models.Role{ID: ssoProvAuditorID, Name: "auditor"}, nil).Maybe()
	store.On("GetRoleByName", mock.Anything, "system_admin").Return(&models.Role{ID: ssoProvAdminID, Name: "system_admin"}, nil).Maybe()
	store.On("GetRoleByName", mock.Anything, mock.Anything).Return((*models.Role)(nil), storage.ErrRoleNotFound).Maybe()
	for _, r := range []*models.Role{{ID: ssoProvDefaultID, Name: "system_viewer"}, {ID: ssoProvAuditorID, Name: "auditor"}, {ID: ssoProvAdminID, Name: "system_admin"}} {
		store.On("GetRole", mock.Anything, r.ID).Return(r, nil).Maybe()
	}
	store.On("AssignRole", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.roleGrants = append(obs.roleGrants, ssoProvWrite{a.Get(1).(uint), a.Get(2).(uint)})
	}).Return(nil).Maybe()
	store.On("AddUserToGroup", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.groupAdds = append(obs.groupAdds, ssoProvWrite{a.Get(1).(uint), a.Get(2).(uint)})
	}).Return(nil).Maybe()
	store.On("ListGroups", mock.Anything).Return([]*models.Group{{ID: ssoProvEngGroup, Name: "eng"}, {ID: ssoProvAdmGroup, Name: "idp-admins"}}, nil).Maybe()
	store.On("GetUserGroups", mock.Anything, mock.Anything).Return([]*models.Group{}, nil).Maybe()
	store.On("GetGroupRoles", mock.Anything, ssoProvEngGroup).Return([]*models.Role{}, nil).Maybe()
	store.On("GetGroupRoles", mock.Anything, ssoProvAdmGroup).Return([]*models.Role{{ID: ssoProvAdminID, Name: "system_admin"}}, nil).Maybe()
	store.On("ListUserLiveGroupMemberships", mock.Anything, mock.Anything).Return([]storage.UserGroupMembershipAt{}, nil).Maybe()
	store.On("GetUserRoles", mock.Anything, mock.Anything).Return([]*models.Role{}, nil).Maybe()
	store.On("GetRolePermissions", mock.Anything, mock.Anything).Return([]*models.Permission{}, nil).Maybe()
	store.On("RoleSetBypassesPermissionChecks", mock.Anything, mock.Anything).Return(false, nil).Maybe()
	store.On("CreateSession", mock.Anything, mock.Anything).Run(func(a mock.Arguments) {
		obs.sessions++
		obs.sessionUser = a.Get(1).(*models.Session).UserID
	}).Return(&models.Session{ID: 1, SessionToken: "tok"}, nil).Maybe()
	store.On("SetAccountStateIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Maybe()
	store.On("UpdateLastLogin", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil).Maybe()

	_, _, _, err = c.CompleteSSO(context.Background(), "okta", "auth-code", in.state, "ua", "203.0.113.9")
	for _, call := range store.Calls {
		m := call.Method
		if ssoProvStorageReader(m) || slices.Contains(ssoProvBenign, m) {
			continue
		}
		switch m {
		case "ConsumeSSOLoginState", "SetUserSSOOwnerIfMatches", "CreateUser", "AssignRole", "AddUserToGroup":
		default:
			obs.unclassed = append(obs.unclassed, m)
		}
	}
	for _, call := range store.Calls {
		if call.Method == "ConsumeSSOLoginState" {
			obs.consumed = append(obs.consumed, call.Arguments.String(1))
		}
	}
	return obs, err
}

// ssoProvDomainOK is the allowlist as the specification states it: the email has exactly
// one "@", a non-empty local part and domain, and the domain equals an allowlisted one
// ignoring ASCII case.
func ssoProvDomainOK(sel uint8, email string) bool {
	var list []string
	switch sel % 3 {
	case 0:
		return true
	case 1:
		list = []string{"x.io"}
	default:
		list = []string{"allowed.com"}
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return false
	}
	return slices.Contains(list, strings.ToLower(domain))
}

// ssoProvVictimMaySignIn is the login gate as the specification states it: an active
// account in a state that may sign in; a blank or unknown state fails closed.
func ssoProvVictimMaySignIn(in ssoProvIn) bool {
	return in.victimLive && slices.Contains([]string{AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired},
		strings.TrimSpace(in.victimSt))
}

// ssoProvVerdict is the oracle; "" means no violation.
func ssoProvVerdict(in ssoProvIn, obs ssoProvObs) string {
	if len(obs.unclassed) > 0 {
		return "storage write outside the classified set: " + strings.Join(obs.unclassed, ",")
	}
	stateOK := in.state == ssoFuzzState && in.rowProv == "okta" && in.rowExp >= 0
	verified := ssoProvVerified(in.verSel)
	// verSel is reduced mod 6 by the caller (ssoProvMk).
	// The claims the harness put in the token, as verifyIDToken must hand them on: an
	// explicit "not verified" drops the email.
	emailKept := in.email
	if in.verSel != 0 && !verified {
		emailKept = ""
	}
	subExt := ssoExternalID("okta", in.sub)
	own := eclOwner{"okta", in.sub}
	victimOwner, victimOwned := eclOwnerOf(in.victimProv, in.victimSub, in.victimExt)
	victimBindable := !victimOwned || (victimOwner == eclOwner{"okta", ""} && in.sub != "")

	if len(obs.claims) > 1 {
		return "more than one owner bind for one login"
	}
	for _, cl := range obs.claims {
		wantExt := in.victimExt
		if in.victimExt == "" || strings.HasPrefix(in.victimExt, "sso:") {
			wantExt = subExt
		}
		if cl.id != ssoProvVictimID || !victimBindable || !verified || in.email != ssoProvVictimEm || !stateOK ||
			cl.to.Provider != "okta" || cl.to.Subject != in.sub || cl.to.ExternalID != wantExt {
			return "owner bound outside the verified-email route onto an account with no owner"
		}
		if !ssoProvVictimMaySignIn(in) {
			return "owner bound to an account that may not sign in"
		}
	}
	if end, ok := eclOwnerOf(obs.victimEnd.SSOProvider, obs.victimEnd.SSOSubject, obs.victimEnd.ExternalID); victimOwned &&
		(!ok || (end != victimOwner && !(victimOwner.sub == "" && end == own))) {
		return "the victim's owner was replaced"
	}
	if len(obs.consumed) > 1 || (len(obs.consumed) == 1 && obs.consumed[0] != in.state) {
		return "login state consumed more than once or under another key"
	}

	// Writes of the provisioning and reconcile steps, on any outcome.
	if len(obs.creates) > 1 {
		return "more than one account created for one login"
	}
	for _, u := range obs.creates {
		switch {
		case !stateOK:
			return "account created from an invalid login state"
		case !in.auto:
			return "account created with auto-provisioning off"
		case strings.TrimSpace(emailKept) == "":
			return "account created for a token whose email was blank or explicitly unverified"
		case !ssoProvDomainOK(in.domainSel, emailKept):
			return "account created for an email outside the domain allowlist"
		case u.ExternalID != subExt || u.SSOProvider != "okta" || u.SSOSubject != in.sub || strings.TrimSpace(in.sub) == "":
			return "created account is not owned by the token's own provider and subject"
		case verified && u.Email != emailKept:
			return "created account does not carry the verified email of record"
		case !verified && in.idpEmail && u.Email != emailKept:
			return "created account does not carry the IdP-administered email of record"
		case !verified && !in.idpEmail && (u.Email != "" || u.EmailFolded != ""):
			// D7 (INFOSEC-SSO-BINDING-1): an unverified address is not an email of record.
			return "created account carries an unverified email of record"
		case !u.IsActive || u.AccountState != AccountActive:
			return "created account is not a plain active account"
		}
	}
	asserted := ssoProvAsserted(in)
	assertedSet := map[string]bool{}
	if in.groupShape%4 == 1 {
		for _, g := range asserted {
			assertedSet[strings.TrimSpace(g)] = true
		}
	} else if in.groupShape%4 == 2 && len(asserted) > 0 {
		assertedSet[strings.TrimSpace(asserted[0])] = true
	}
	for _, g := range obs.roleGrants {
		okUser := g.user == ssoProvNewID || g.user == ssoProvVictimID || g.user == ssoProvBoundID
		if !okUser {
			return "role granted to an account that does not exist in the world"
		}
		if g.target == ssoProvAdminID {
			return "admin-tier role granted from a login"
		}
		switch g.target {
		case ssoProvDefaultID:
			if g.user != ssoProvNewID || len(obs.creates) != 1 {
				return "default role granted to an account this login did not create"
			}
		case ssoProvAuditorID:
			if !in.roleMap || !assertedSet["g-aud"] {
				return "mapped role granted without its group asserted in the claim"
			}
		default:
			return "role granted that is neither the default nor a mapped one"
		}
	}
	for _, g := range obs.groupAdds {
		if g.target == ssoProvAdmGroup {
			return "user added to an admin-conferring group by a claim"
		}
		if g.target != ssoProvEngGroup || !in.groupSync || !assertedSet["eng"] {
			return "group membership granted without its name asserted in the claim"
		}
	}

	if obs.sessions == 0 && obs.sessionUser == 0 {
		return ""
	}
	if obs.sessions != 1 {
		return "more than one session minted for one login"
	}
	if !stateOK || !slices.Equal(obs.consumed, []string{in.state}) {
		return "session minted without consuming exactly the issued, valid state once"
	}
	var owner eclOwner
	var owned bool
	var email string
	switch obs.sessionUser {
	case ssoProvVictimID:
		email = ssoProvVictimEm
		owner, owned = eclOwnerOf(obs.victimEnd.SSOProvider, obs.victimEnd.SSOSubject, obs.victimEnd.ExternalID)
		if !ssoProvVictimMaySignIn(in) {
			return "session minted for a suspended or inactive account"
		}
	case ssoProvBoundID:
		owner, owned, email = eclOwner{"okta", ssoProvBoundSub}, true, ssoProvBoundEm
	case ssoProvNewID:
		if len(obs.creates) != 1 {
			return "session minted for an account that was never created"
		}
		return ""
	default:
		return "session minted for an account that does not exist in the world"
	}
	// D1: the account is entered only by its owner.
	if !owned || owner != own {
		return "session minted for an account the token's identity does not own"
	}
	byEmail := verified && in.email != "" && in.email == email
	if in.sub == "" && !byEmail {
		return "session minted for an account the token does not name (a subject-less identity without its verified email)"
	}
	for _, cl := range obs.claims {
		if cl.id != obs.sessionUser {
			return "owner bound on an account other than the one logged in"
		}
	}
	if len(obs.creates) > 0 {
		return "an account was created although the login went to an existing one"
	}
	return ""
}

func ssoProvClamp(in *ssoProvIn) {
	in.rowExp = max(-1_000_000, min(1_000_000, in.rowExp))
	in.sub = strings.ToValidUTF8(in.sub, "�")
	in.email = strings.ToValidUTF8(in.email, "�")
}

func ssoProvExt(sel uint8, sub string) string {
	switch sel % 6 {
	case 0:
		return ""
	case 1:
		return "sso:okta:victim-sub"
	case 2:
		return "sso:other:victim-sub"
	case 3:
		return "scim-ext-1"
	case 4:
		return "sso:okta:"
	default:
		return "sso:okta:" + sub
	}
}

// ssoProvCols are the victim's owner columns for extSel: none for sel/6 even (an
// owner, if any, held only in the legacy external id, as before schema epoch 19); for
// sel/6 odd, the owner the external id names (a bind since epoch 19 writes both), and
// for the bare SCIM id an okta owner (a SCIM account an SSO identity has bound).
func ssoProvCols(sel uint8, ext string) (string, string) {
	if (sel/6)%2 == 0 {
		return "", ""
	}
	if sel%6 == 3 {
		return "okta", "victim-sub"
	}
	if o, ok := eclOwnerOf("", "", ext); ok {
		return o.prov, o.sub
	}
	return "", ""
}

func FuzzCompleteSSOProvisionAndLinking(f *testing.F) {
	idp := &ssoFuzzIdP{}
	srv := httptest.NewServer(idp)
	f.Cleanup(srv.Close)

	type seed struct {
		sub, email string
		verSel     uint8
		rowProv    string
		rowExp     int64
		state      string
		extSel     uint8
		live       bool
		stSel      uint8
		auto       bool
		domainSel  uint8
		groupSync  bool
		roleMap    bool
		groupMask  uint8
		groupShape uint8
		idpEmail   bool // SSOProvider.IdPAdministersEmail (insecure_idp_administers_email)
	}
	const (
		v     = ssoProvVictimEm
		st    = ssoFuzzState
		okta  = "okta"
		newsb = "new-sub"
	)
	for _, s := range []seed{
		{ssoProvBoundSub, "", 0, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},        // subject login, bound account
		{newsb, v, 1, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},                   // verified email links never-federated account
		{newsb, v, 0, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},                    // email_verified absent, existing account: not linked; INFOSEC-SSO-BINDING-1 (D7): JIT creates a separate account with no email of record (was: refused as a duplicate email)
		{newsb, v, 2, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},                    // explicitly unverified
		{newsb, v, 3, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},                   // verified as the string "true"
		{newsb, v, 5, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},                   // verified as a number
		{newsb, v, 1, okta, 300, st, 2, true, 0, true, 0, false, false, 0, 0, false},                    // account bound to ANOTHER provider
		{newsb, v, 1, okta, 300, st, 3, true, 0, false, 0, false, false, 0, 0, false},                   // bare SCIM external id
		{newsb, v, 1, okta, 300, st, 1, true, 0, false, 0, false, false, 0, 0, false},                   // other subject, same provider
		{newsb, v, 1, okta, 300, st, 0, true, 1, false, 0, false, false, 0, 0, false},                   // suspended
		{newsb, v, 1, okta, 300, st, 0, false, 0, false, 0, false, false, 0, 0, false},                  // inactive
		{newsb, v, 1, okta, 300, st, 0, true, 3, false, 0, false, false, 0, 0, false},                   // pending first login
		{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},           // provision a new account
		{newsb, "new@x.io", 0, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},           // provision, claim absent
		{newsb, "new@x.io", 2, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},           // provision, explicitly unverified
		{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},          // provisioning off
		{newsb, "new@evil.io", 1, okta, 300, st, 0, true, 0, true, 2, false, false, 0, 0, false},        // domain outside the allowlist
		{newsb, "a@x.io@allowed.com", 1, okta, 300, st, 0, true, 0, true, 2, false, false, 0, 0, false}, // two @ signs
		{newsb, "new@X.IO", 1, okta, 300, st, 0, true, 0, true, 1, false, false, 0, 0, false},           // allowlisted domain, other case
		{newsb, "", 1, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},                   // no email
		{"", "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},              // blank subject
		{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, true, true, 0b001101, 1, false},      // groups: eng, g-aud, g-admin
		{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, true, true, 0b000010, 1, false},      // groups: the admin-conferring native group
		{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, true, true, 0b100001, 2, false},      // bare string, padded name
		{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, true, true, 0b001000, 3, false},      // groups claim of the wrong type
		{newsb, v, 1, okta, -5, st, 0, true, 0, true, 0, false, false, 0, 0, false},                     // expired state
		{newsb, v, 1, "other", 300, st, 0, true, 0, true, 0, false, false, 0, 0, false},                 // state of another provider
		{newsb, v, 1, okta, 300, "state-other", 0, true, 0, true, 0, false, false, 0, 0, false},         // state never issued
		{ssoProvBoundSub, ssoProvBoundEm, 1, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},
		{ssoProvBoundSub, v, 1, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false},   // subject of one account, email of another
		{newsb, "VICTIM@x.io", 1, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false}, // email differing only in case: the match is exact
		// INFOSEC-SSO-BINDING-1 shapes.
		{newsb, "new@x.io", 0, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, true}, // claim absent, insecure_idp_administers_email: email stored
		{newsb, v, 0, okta, 300, st, 0, true, 0, true, 0, false, false, 0, 0, true},          // claim absent, IdP-administered, existing account: duplicate refused
		{newsb, v, 1, okta, 300, st, 7, true, 0, true, 0, false, false, 0, 0, false},         // owner columns: same provider, other subject (F2)
		{newsb, v, 1, okta, 300, st, 8, true, 0, true, 0, false, false, 0, 0, false},         // owner columns: another provider (F1)
		{newsb, v, 1, okta, 300, st, 9, true, 0, true, 0, false, false, 0, 0, false},         // SCIM account already bound by an okta subject
		{"victim-sub", v, 1, okta, 300, st, 9, true, 0, true, 0, false, false, 0, 0, false},  // SCIM account entered by its owner
		{newsb, v, 1, okta, 300, st, 4, true, 0, true, 0, false, false, 0, 0, false},         // legacy subject-less owner: upgraded by the first subject
		{newsb, v, 1, okta, 300, st, 10, true, 0, true, 0, false, false, 0, 0, false},        // subject-less owner columns: upgraded by the first subject
		{"", v, 1, okta, 300, st, 10, true, 0, true, 0, false, false, 0, 0, false},           // subject-less owner entered by a subject-less login
		{newsb, "", 0, okta, 300, st, 5, true, 0, false, 0, false, false, 0, 0, false},       // legacy owner entered by subject alone
		{newsb, "", 0, okta, 300, st, 11, true, 0, false, 0, false, false, 0, 0, false},      // owner columns entered by subject alone
	} {
		f.Add(s.sub, s.email, s.verSel, s.rowProv, s.rowExp, s.state, s.extSel, s.live, s.stSel, s.auto, s.domainSel,
			s.groupSync, s.roleMap, s.groupMask, s.groupShape, s.idpEmail)
	}

	mk := func(s seed) ssoProvIn {
		in := ssoProvIn{sub: s.sub, email: s.email, verSel: s.verSel % 6, rowProv: s.rowProv, rowExp: s.rowExp, state: s.state,
			victimExt: ssoProvExt(s.extSel, s.sub), victimLive: s.live, victimSt: ssoProvStates[int(s.stSel)%len(ssoProvStates)],
			auto: s.auto, domainSel: s.domainSel, groupSync: s.groupSync, roleMap: s.roleMap, groupMask: s.groupMask, groupShape: s.groupShape, idpEmail: s.idpEmail}
		in.victimProv, in.victimSub = ssoProvCols(s.extSel, in.victimExt)
		ssoProvClamp(&in)
		return in
	}

	// Liveness: the pristine seeds start where they claim.
	run := func(s seed) (ssoProvObs, ssoProvIn) {
		in := mk(s)
		o, _ := ssoProvRun(f, srv.URL, idp, in)
		return o, in
	}
	if o, _ := run(seed{newsb, v, 1, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false}); o.sessionUser != ssoProvVictimID || len(o.claims) != 1 {
		f.Fatalf("liveness: a verified email did not link and log in the victim: %+v", o)
	}
	if o, _ := run(seed{ssoProvBoundSub, "", 0, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false}); o.sessionUser != ssoProvBoundID {
		f.Fatalf("liveness: subject login did not reach the bound account: %+v", o)
	}
	if o, _ := run(seed{newsb, v, 0, okta, 300, st, 0, true, 0, false, 0, false, false, 0, 0, false}); o.sessions != 0 {
		f.Fatalf("liveness: an email without email_verified minted a session for an existing account: %+v", o)
	}
	if o, _ := run(seed{newsb, "new@x.io", 1, okta, 300, st, 0, true, 0, true, 0, true, true, 0b001101, 1, false}); o.sessionUser != ssoProvNewID ||
		len(o.creates) != 1 || len(o.roleGrants) < 2 || len(o.groupAdds) != 1 {
		f.Fatalf("liveness: provisioning with groups did not create, grant the default and mapped roles and add the group: %+v", o)
	}

	f.Fuzz(func(t *testing.T, sub, email string, verSel uint8, rowProv string, rowExp int64, state string, extSel uint8,
		live bool, stSel uint8, auto bool, domainSel uint8, groupSync, roleMap bool, groupMask, groupShape uint8, idpEmail bool) {
		in := mk(seed{sub, email, verSel, rowProv, rowExp, state, extSel, live, stSel, auto, domainSel, groupSync, roleMap, groupMask, groupShape, idpEmail})
		in.trust = verSel >= 128 // the SAML-only opt-in is irrelevant to OIDC; the oracle ignores it
		var obs ssoProvObs
		fuzzutil.Guard(t.Fatalf, "CompleteSSO", func() { obs, _ = ssoProvRun(t, srv.URL, idp, in) })
		if msg := ssoProvVerdict(in, obs); msg != "" {
			t.Fatalf("%s\ninput: %+v\nobserved: %+v", msg, in, obs)
		}
	})
}
