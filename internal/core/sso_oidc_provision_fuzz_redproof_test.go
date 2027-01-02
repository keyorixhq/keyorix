package core

// Red proof and behaviour pins for FuzzCompleteSSOProvisionAndLinking
// (sso_oidc_provision_fuzz_test.go): the oracle is silent on correct logins and refusals
// and names every planted violation, and the fake world does what the seed shapes claim,
// so a green fuzz run cannot be an artefact of every login being refused.

import (
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ssoProvLinkIn is a verified-email login of the never-federated victim account.
func ssoProvLinkIn() ssoProvIn {
	return ssoProvIn{sub: "s", email: ssoProvVictimEm, verSel: 1, rowProv: "okta", rowExp: 300, state: ssoFuzzState,
		victimLive: true, victimSt: AccountActive}
}

// ssoProvLinkObs is what a correct login of ssoProvLinkIn leaves behind.
func ssoProvLinkObs() ssoProvObs {
	return ssoProvObs{sessions: 1, sessionUser: ssoProvVictimID, consumed: []string{ssoFuzzState},
		claims:    []ssoProvBind{{id: ssoProvVictimID, to: storage.SSOOwnerBinding{Provider: "okta", Subject: "s", ExternalID: "sso:okta:s"}, applied: true}},
		victimEnd: models.User{ID: ssoProvVictimID, SSOProvider: "okta", SSOSubject: "s", ExternalID: "sso:okta:s"}}
}

// ssoProvJITIn provisions a new account with the groups eng, g-aud and g-admin asserted.
func ssoProvJITIn() ssoProvIn {
	return ssoProvIn{sub: "s", email: "new@x.io", verSel: 1, rowProv: "okta", rowExp: 300, state: ssoFuzzState,
		victimLive: true, victimSt: AccountActive, auto: true, groupSync: true, roleMap: true,
		groupMask: 0b001101, groupShape: 1}
}

func ssoProvJITObs() ssoProvObs {
	return ssoProvObs{sessions: 1, sessionUser: ssoProvNewID, consumed: []string{ssoFuzzState},
		creates: []models.User{{Email: "new@x.io", ExternalID: "sso:okta:s", SSOProvider: "okta", SSOSubject: "s",
			IsActive: true, AccountState: AccountActive}},
		roleGrants: []ssoProvWrite{{ssoProvNewID, ssoProvDefaultID}, {ssoProvNewID, ssoProvAuditorID}},
		groupAdds:  []ssoProvWrite{{ssoProvNewID, ssoProvEngGroup}}}
}

func TestSSOProvOracle_RedProof(t *testing.T) {
	// The oracle is silent on the correct logins and on a plain refusal.
	for name, c := range map[string]struct {
		in  ssoProvIn
		obs ssoProvObs
	}{
		"verified email links the victim": {ssoProvLinkIn(), ssoProvLinkObs()},
		"provisioning with groups":        {ssoProvJITIn(), ssoProvJITObs()},
		"refusal, nothing written":        {ssoProvLinkIn(), ssoProvObs{consumed: []string{ssoFuzzState}}},
	} {
		if msg := ssoProvVerdict(c.in, c.obs); msg != "" {
			t.Fatalf("oracle rejects %s: %s", name, msg)
		}
	}

	type mutant func(*ssoProvIn, *ssoProvObs)
	for name, c := range map[string]struct {
		in  func() ssoProvIn
		obs func() ssoProvObs
		mut mutant
	}{
		// linking and the session
		"unverified email links":     {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.verSel = 0 }},
		"explicitly unverified link": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.verSel = 2 }},
		"number as verified links":   {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.verSel = 5 }},
		"other provider's account": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.victimExt = "sso:other:x"
		}},
		"claim over a federated account": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.victimExt = "sso:okta:old"
		}},
		"suspended account":   {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.victimSt = AccountSuspended }},
		"inactive account":    {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.victimLive = false }},
		"blank account state": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.victimSt = "" }},
		"expired state":       {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.rowExp = -1 }},
		"state of another provider": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.rowProv = "other"
		}},
		"state never issued":   {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.state = "x" }},
		"state consumed twice": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.consumed = []string{ssoFuzzState, ssoFuzzState} }},
		"state never consumed": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.consumed = nil }},
		"email mismatch":       {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) { in.email = "VICTIM@x.io" }},
		"two sessions":         {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.sessions = 2 }},
		"unknown user":         {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.sessionUser = 99 }},
		"claim of someone else": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.claims[0].id = ssoProvBoundID
		}},
		"claim binds another provider": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.claims[0].to.Provider = "other" }},
		"two claims":                   {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.claims = append(o.claims, o.claims[0]) }},
		"session for the wrong account": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, o *ssoProvObs) {
			o.sessionUser, o.claims = ssoProvBoundID, nil
			in.email, in.sub = ssoProvVictimEm, "other-sub"
		}},
		// INFOSEC-SSO-BINDING-1: the owner columns and the e-mail of record (D7).
		"bind over owner columns of another subject": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.victimProv, in.victimSub = "okta", "old"
		}},
		"bind over owner columns of another provider": {ssoProvLinkIn, ssoProvLinkObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.victimProv, in.victimSub = "other", "s"
		}},
		"session for an account another subject owns": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.claims, o.victimEnd.SSOSubject = nil, "other"
		}},
		"unverified email stored without IdP administration": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.verSel = 0
		}},
		"created account without owner columns": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.creates[0].SSOProvider, o.creates[0].SSOSubject = "", ""
		}},
		"unclassified write": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) { o.unclassed = []string{"UpdateUser"} }},

		// provisioning
		"account created with provisioning off": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.auto = false }},
		"account created for an unverified email": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.verSel = 2
		}},
		"account created for a blank email": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, o *ssoProvObs) {
			in.email, o.creates[0].Email = "", ""
		}},
		"account created outside the allowlist": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.domainSel = 2
		}},
		"account created for a two-@ email": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, o *ssoProvObs) {
			in.domainSel, in.email = 2, "a@x.io@allowed.com"
			o.creates[0].Email = in.email
		}},
		"account created from an invalid state": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.rowExp = -1 }},
		"created account bound elsewhere": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.creates[0].ExternalID = "sso:other:s"
		}},
		"created account with another email": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.creates[0].Email = "boss@x.io"
		}},
		"created account not active": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.creates[0].AccountState = AccountPendingFirstLogin
		}},
		"two accounts created":                {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) { o.creates = append(o.creates, o.creates[0]) }},
		"session for a never-created account": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) { o.creates = nil }},

		// roles and groups from the claim
		"admin role granted": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.roleGrants = append(o.roleGrants, ssoProvWrite{ssoProvNewID, ssoProvAdminID})
		}},
		"unmapped role granted": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.roleGrants = append(o.roleGrants, ssoProvWrite{ssoProvNewID, 77})
		}},
		"mapped role without its group": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.groupMask = 0b000001 }},
		"mapped role with the claim of the wrong type": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) {
			in.groupShape = 3
		}},
		"mapped role with an absent claim": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.groupShape = 0 }},
		"mapped role with the mapping off": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.roleMap = false }},
		"default role to an existing account": {ssoProvLinkIn, ssoProvLinkObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.roleGrants = []ssoProvWrite{{ssoProvVictimID, ssoProvDefaultID}}
		}},
		"role to a stranger": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.roleGrants = []ssoProvWrite{{99, ssoProvAuditorID}}
		}},
		"admin-conferring group joined": {ssoProvJITIn, ssoProvJITObs, func(_ *ssoProvIn, o *ssoProvObs) {
			o.groupAdds = append(o.groupAdds, ssoProvWrite{ssoProvNewID, ssoProvAdmGroup})
		}},
		"group joined without its name asserted": {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.groupMask = 0b000100 }},
		"group joined with group sync off":       {ssoProvJITIn, ssoProvJITObs, func(in *ssoProvIn, _ *ssoProvObs) { in.groupSync = false }},
	} {
		in, obs := c.in(), c.obs()
		obs.claims = slices.Clone(obs.claims)
		obs.creates = slices.Clone(obs.creates)
		obs.roleGrants = slices.Clone(obs.roleGrants)
		obs.groupAdds = slices.Clone(obs.groupAdds)
		c.mut(&in, &obs)
		if ssoProvVerdict(in, obs) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}

	// A refusal that still wrote: a claim of an account that may sign in, refused
	// later, is allowed; a claim of one that may not is not (SSO-SUSPENDED-LINK-1).
	refused := ssoProvLinkObs()
	refused.sessions, refused.sessionUser = 0, 0
	if msg := ssoProvVerdict(ssoProvLinkIn(), refused); msg != "" {
		t.Errorf("oracle flags a correct claim on a refused login: %s", msg)
	}
	for name, mut := range map[string]func(*ssoProvIn){
		"claim with an unverified email on a refused login": func(in *ssoProvIn) { in.verSel = 0 },
		"claim from an expired state on a refused login":    func(in *ssoProvIn) { in.rowExp = -1 },
		"claim of a suspended account on a refused login":   func(in *ssoProvIn) { in.victimSt = AccountSuspended },
		"claim of an inactive account on a refused login":   func(in *ssoProvIn) { in.victimLive = false },
		"claim of a blank-state account on a refused login": func(in *ssoProvIn) { in.victimSt = "" },
	} {
		in := ssoProvLinkIn()
		mut(&in)
		if ssoProvVerdict(in, refused) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}
	created := ssoProvJITObs()
	created.sessions, created.sessionUser = 0, 0
	for name, mut := range map[string]func(*ssoProvIn){
		"provisioning off, refused":      func(in *ssoProvIn) { in.auto = false },
		"explicitly unverified, refused": func(in *ssoProvIn) { in.verSel = 4 },
		"domain refused, refused":        func(in *ssoProvIn) { in.domainSel = 2 },
	} {
		in := ssoProvJITIn()
		mut(&in)
		if ssoProvVerdict(in, created) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}
}

// TestSSOProvSeeds_Behaviour pins what the world does for the seed shapes.
func TestSSOProvSeeds_Behaviour(t *testing.T) {
	idp := &ssoFuzzIdP{}
	srv := httptest.NewServer(idp)
	t.Cleanup(srv.Close)

	link := ssoProvLinkIn()
	link.sub = "new-sub"
	jit := ssoProvJITIn()
	jit.sub = "new-sub"
	type want struct {
		user                  uint
		claims, creates       int
		roleGrants, groupAdds int
	}
	for name, c := range map[string]struct {
		in  ssoProvIn
		mut func(*ssoProvIn)
		w   want
	}{
		"verified email links":                            {link, func(*ssoProvIn) {}, want{user: ssoProvVictimID, claims: 1}},
		"verified as the string true":                     {link, func(in *ssoProvIn) { in.verSel = 3 }, want{user: ssoProvVictimID, claims: 1}},
		"email_verified absent":                           {link, func(in *ssoProvIn) { in.verSel = 0 }, want{}},
		"explicitly unverified":                           {link, func(in *ssoProvIn) { in.verSel = 2 }, want{}},
		"number is not verified":                          {link, func(in *ssoProvIn) { in.verSel = 5 }, want{}},
		"bound to another provider":                       {link, func(in *ssoProvIn) { in.victimExt = "sso:other:v" }, want{}},
		"bare scim id, verified":                          {link, func(in *ssoProvIn) { in.victimExt = "scim-ext-1" }, want{user: ssoProvVictimID, claims: 1}}, // INFOSEC-SSO-BINDING-1: was claims 0 (no claim over a SCIM id); the owner columns bind and the SCIM id stays,
		"suspended, refused unclaimed":                    {link, func(in *ssoProvIn) { in.victimSt = AccountSuspended }, want{}},                              // SSO-SUSPENDED-LINK-1: was claims 1 (claimed, then refused)
		"inactive, refused unclaimed":                     {link, func(in *ssoProvIn) { in.victimLive = false }, want{}},
		"deprovisioned, refused unclaimed":                {link, func(in *ssoProvIn) { in.victimSt = AccountDeprovisioned }, want{}},
		"pending first login":                             {link, func(in *ssoProvIn) { in.victimSt = AccountPendingFirstLogin }, want{user: ssoProvVictimID, claims: 1}},
		"expired state":                                   {link, func(in *ssoProvIn) { in.rowExp = -1 }, want{}},
		"state of another provider":                       {link, func(in *ssoProvIn) { in.rowProv = "other" }, want{}},
		"state never issued":                              {link, func(in *ssoProvIn) { in.state = "x" }, want{}},
		"subject names the bound user":                    {link, func(in *ssoProvIn) { in.sub, in.email, in.verSel = ssoProvBoundSub, "", 0 }, want{user: ssoProvBoundID}},
		"existing account, absent claim, provisioning on": {link, func(in *ssoProvIn) { in.verSel, in.auto = 0, true }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}}, // INFOSEC-SSO-BINDING-1 (D7): was refused as a duplicate email; the unverified address is not stored, so a separate account without an email is created
		"provision, verified":                             {jit, func(in *ssoProvIn) { in.groupSync, in.roleMap = false, false }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
		"provision, claim absent":                         {jit, func(in *ssoProvIn) { in.verSel, in.groupSync, in.roleMap = 0, false, false }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
		"provision, claim absent, IdP administers email":  {jit, func(in *ssoProvIn) { in.verSel, in.idpEmail, in.groupSync, in.roleMap = 0, true, false, false }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
		"owner columns of another subject":                {link, func(in *ssoProvIn) { in.victimProv, in.victimSub = "okta", "old" }, want{}}, // INFOSEC-SSO-BINDING-1: refused, owner kept
		"owner columns of another provider":               {link, func(in *ssoProvIn) { in.victimProv, in.victimSub = "other", "v" }, want{}},
		"subject-less owner upgraded":                     {link, func(in *ssoProvIn) { in.victimProv = "okta" }, want{user: ssoProvVictimID, claims: 1}},
		"provision, explicitly unverified":                {jit, func(in *ssoProvIn) { in.verSel = 2 }, want{}},
		"provisioning off":                                {jit, func(in *ssoProvIn) { in.auto = false }, want{}},
		"domain outside the allowlist":                    {jit, func(in *ssoProvIn) { in.domainSel, in.email = 2, "new@evil.io" }, want{}},
		"two @ signs":                                     {jit, func(in *ssoProvIn) { in.domainSel, in.email = 2, "a@x.io@allowed.com" }, want{}},
		"allowlisted domain, other case":                  {jit, func(in *ssoProvIn) { in.domainSel, in.email, in.groupSync, in.roleMap = 1, "new@X.IO", false, false }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
		"no email":                                        {jit, func(in *ssoProvIn) { in.email = "" }, want{}},
		"blank subject":                                   {jit, func(in *ssoProvIn) { in.sub = " " }, want{}},
		"groups: default, mapped, group":                  {jit, func(*ssoProvIn) {}, want{user: ssoProvNewID, creates: 1, roleGrants: 2, groupAdds: 1}},
		"the admin-conferring group":                      {jit, func(in *ssoProvIn) { in.groupMask = 0b000010 }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
		"the admin role mapping":                          {jit, func(in *ssoProvIn) { in.groupMask = 0b001000 }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
		"groups as a bare string":                         {jit, func(in *ssoProvIn) { in.groupMask, in.groupShape = 0b100001, 2 }, want{user: ssoProvNewID, creates: 1, roleGrants: 1, groupAdds: 1}},
		"groups of the wrong type":                        {jit, func(in *ssoProvIn) { in.groupShape = 3 }, want{user: ssoProvNewID, creates: 1, roleGrants: 1}},
	} {
		in := c.in
		c.mut(&in)
		obs, _ := ssoProvRun(t, srv.URL, idp, in)
		got := want{obs.sessionUser, len(obs.claims), len(obs.creates), len(obs.roleGrants), len(obs.groupAdds)}
		if got != c.w {
			t.Errorf("%s: observed %+v, want %+v (%+v)", name, got, c.w, obs)
		}
		if msg := ssoProvVerdict(in, obs); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
}
