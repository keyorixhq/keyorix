package core

// ESAML2(a) target: the same account-linking oracle as FuzzCompleteSAMLAccountLinking,
// but with the REAL internal/saml parser (signature, audience, recipient, time,
// InResponseTo, namespace-strict NameID) fed a locally signed response, and with the
// REAL sqlite storage behind it, so the lookup keys are the ones production uses
// (GetUserByEmail folds the key through identity.NewFoldedName; GetUserByExternalID is
// an exact match). The harness chooses the assertion SHAPE (what an IdP controls):
// NameID text, how many email attributes there are and in which order, how many values
// each carries, blank values, a decoy attribute that carries the victim's address under
// another name, a subject-id attribute naming another user, a missing email attribute.
//
// The account rule is D1 of INFOSEC-SSO-BINDING-1 (the SSO subject is the identity),
// stated as in FuzzCompleteSAMLAccountLinking: an account's SSO owner is its recorded
// (sso_provider, sso_subject), else its legacy external id "sso:<provider>:<subject>",
// else none (a bare SCIM external id names no owner). A session is for the account
// the identity (corp, NameID) owns, or, with TrustAssertedEmail, for the account an
// asserted email names when it had no owner (or corp's subject-less owner); that
// account is bound to (corp, NameID) in the same login, once. An account owned by
// another provider or another subject of corp is never entered. The only write is
// that bind: owner (corp, NameID), external id "sso:corp:<NameID>" unless the account
// carries a bare SCIM external id, which stays.
//
// Readings taken where the code's rule is not stated (each is a question to the owner,
// not a verdict):
//   - Subject: the NameID text, byte for byte (CompleteSAML never trims it), compared
//     exactly with the owner's subject.
//   - Email: extractAssertion refuses the assertion when the email-named attributes
//     carry two non-blank (trimmed) values that differ after NFC and lower case (#5674)
//     and otherwise uses the first value. The oracle does not copy that: it accepts a
//     link by email only when SOME
//     email value of an email-named attribute names the account under the documented
//     key (INV-CORE-sso-scim-external-identity-folded-at-boundary: NFC + lowercase;
//     NFKC variants stay distinct), computed here with an independent fold
//     (full Unicode lowercase, cases.Lower, over NFC; not the PRECIS profile production
//     uses). A match the oracle's fold does not accept is a "fold-only link".
//   - A session of ANY route (subject or email) minted on an assertion carrying two
//     email values that are different addresses is an "ambiguous email" violation.
//     "Different" is judged with srSameAddress (per-code-point lower case, no final-sigma
//     context, with NFC before or after it), so a pair the documented key merges is never
//     reported, whichever order the fold applies its steps in.
//
// What it does NOT verify: signature/audience/time validity (internal/saml targets),
// the gates after the link (see FuzzSSOLoginGatesMatchPasswordLogin), auto-provisioning,
// OIDC, replicas racing the bind, the auth.sso_bound_elsewhere_refused row (the mock
// target FuzzCompleteSAMLAccountLinking checks it), Postgres key collation (sqlite only), XML-invalid
// characters (the harness drops them: the XML encoder cannot carry them, so they
// cannot reach the parser at all), and any IdP behaviour beyond the assertion shapes
// listed above.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	csaml "github.com/crewjam/saml"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/saml"
	"github.com/keyorixhq/keyorix/internal/saml/samltest"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const (
	srIdPEntity = "https://idp.example/entity"
	srSPEntity  = "https://keyorix.internal/saml/corp/metadata"
	srACS       = "https://keyorix.internal/auth/saml/corp/acs"
	srEmailAttr = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	srSubjAttr  = "urn:oasis:names:tc:SAML:attribute:subject-id"
)

// Fixed user ids of the world.
const (
	srVictim = uint(1) // email chosen per run, external id chosen per run
	srBound  = uint(2) // sso:corp:bound-sub, recorded owner (corp, bound-sub)
	srTwin   = uint(3) // sso:corp:Bound-Sub (case twin of the bound subject)
	srOther  = uint(4) // sso:other:o-sub (bound to another provider)
	srColon  = uint(5) // sso:corp:a:b (scope-confusing subject)
)

var srVictimEmails = []string{"victim@x.io", "Victim@X.IO", "kim@x.io", "idris@x.io", "sam@x.io",
	"émile@x.io", "i̇dris@x.io", "straße@x.io"}

type srWorld struct {
	once sync.Once
	mu   sync.Mutex
	db   *gorm.DB
	fix  *samltest.IdPFixture
	prov *saml.Provider
	core *KeyorixCore
	err  error
}

var srW srWorld

func srInit(tb testing.TB) *srWorld {
	srW.once.Do(func() {
		w, err := srNewWorld()
		if err != nil {
			srW.err = err
			return
		}
		srW.db, srW.fix, srW.prov, srW.core = w.db, w.fix, w.prov, w.core
	})
	if srW.err != nil {
		tb.Fatalf("world setup: %v", srW.err)
	}
	return &srW
}

// srNewWorld builds a fresh in-memory world (own db, own core, own IdP key).
func srNewWorld() (*srWorld, error) {
	w := &srWorld{}
	if err := i18n.Initialize(&config.Config{Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"}}); err != nil {
		return nil, err
	}
	db, err := gorm.Open(sqlitedialect.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(1)
	if err := kxstorage.MigrateExisting(db); err != nil {
		return nil, err
	}
	fix, err := samltest.NewIdPFixture(srIdPEntity)
	if err != nil {
		return nil, err
	}
	prov, err := saml.NewProvider(saml.Config{Name: "corp", IDPMetadataXML: fix.MetadataXML,
		SPEntityID: srSPEntity, ACSURL: srACS})
	if err != nil {
		return nil, err
	}
	c := NewKeyorixCore(store.NewLocalStorage(db))
	c.ssoProviders = map[string]*SSOProvider{"corp": {Name: "corp", Type: "saml", SAML: prov, AutoProvision: false}}
	// srBound carries the recorded owner columns (the GetUserBySSOOwner route); the
	// others only a legacy sso: external id (the GetUserByExternalID route).
	for _, u := range []struct {
		id         uint
		user, mail string
		ext        string
		prov, subj string
	}{
		{srBound, "bound", "bound@x.io", ssoExternalID("corp", "bound-sub"), "corp", "bound-sub"},
		{srTwin, "twin", "twin@x.io", ssoExternalID("corp", "Bound-Sub"), "", ""},
		{srOther, "other", "other@x.io", ssoExternalID("other", "o-sub"), "", ""},
		{srColon, "colon", "colon@x.io", ssoExternalID("corp", "a:b"), "", ""},
		{srVictim, "victim", "victim@x.io", "", "", ""},
	} {
		row := &models.User{ID: u.id, Username: u.user, UsernameFolded: u.user, Email: u.mail,
			EmailFolded: u.mail, ExternalID: u.ext, SSOProvider: u.prov, SSOSubject: u.subj,
			AccountState: AccountActive, IsActive: true}
		if err := db.Create(row).Error; err != nil {
			return nil, err
		}
	}
	w.db, w.fix, w.prov, w.core = db, fix, prov, c
	return w, nil
}

// srXMLSafe drops what XML 1.0 cannot carry and what an XML parser rewrites (CR), so
// the value the harness asserts is the value the parser sees. U+FFFD is kept.
func srXMLSafe(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n':
			return r
		case r >= 0x20 && r <= 0xD7FF, r >= 0xE000 && r <= 0xFFFD && r != 0xFFFE, r >= 0x10000 && r <= 0x10FFFF:
			return r
		}
		return -1
	}, s)
}

type srIn struct {
	trust      bool
	nameID     string
	e1, e2, e3 string
	shape      uint8
	victimMail uint8
	victimExt  uint8
}

func (in *srIn) clean() {
	in.nameID, in.e1, in.e2, in.e3 = srXMLSafe(in.nameID), srXMLSafe(in.e1), srXMLSafe(in.e2), srXMLSafe(in.e3)
}

func (in srIn) victimEmail() string { return srVictimEmails[int(in.victimMail)%len(srVictimEmails)] }

// victimRow is the victim's initial SSO state for the victimExt selector.
func (in srIn) victimRow() srRow {
	switch in.victimExt % 8 {
	case 0:
		return srRow{} // never federated
	case 1:
		return srRow{ext: ssoExternalID("other", "victim-sub")} // legacy: another provider
	case 2:
		return srRow{ext: "scim-ext-1"} // bare SCIM external id: no owner
	case 3:
		return srRow{ext: ssoExternalID("corp", "")} // legacy subject-less binding
	case 4:
		return srRow{ext: ssoExternalID("corp", "old-sub")} // legacy: another subject of corp
	case 5:
		return srRow{ext: ssoExternalID("corp", "old-sub"), prov: "corp", subj: "old-sub"} // recorded: another subject
	case 6:
		return srRow{ext: "scim-ext-1", prov: "other", subj: "o2"} // SCIM account bound to another provider
	default:
		return srRow{ext: ssoExternalID("corp", ""), prov: "corp"} // recorded subject-less binding
	}
}

// emailAttrs returns the email-named attribute value lists in document order, and the
// attributes to put in the assertion.
func (in srIn) attributes() (attrs []csaml.Attribute, emailValues [][]string) {
	val := func(vs ...string) []csaml.AttributeValue {
		out := make([]csaml.AttributeValue, len(vs))
		for i, v := range vs {
			out[i] = csaml.AttributeValue{Type: "xs:string", Value: v}
		}
		return out
	}
	var a1, a2 *csaml.Attribute
	if in.shape&2 == 0 {
		vs := []string{in.e1}
		if in.shape&1 != 0 {
			vs = append(vs, in.e2)
		}
		a1 = &csaml.Attribute{Name: srEmailAttr, Values: val(vs...)}
	}
	if in.shape&4 != 0 {
		a2 = &csaml.Attribute{Name: srEmailAttr, Values: val(in.e3)}
	}
	ordered := []*csaml.Attribute{a1, a2}
	if in.shape&32 != 0 {
		ordered = []*csaml.Attribute{a2, a1}
	}
	for _, a := range ordered {
		if a == nil {
			continue
		}
		attrs = append(attrs, *a)
		var vs []string
		for _, v := range a.Values {
			if s := strings.TrimSpace(v.Value); s != "" {
				vs = append(vs, s)
			}
		}
		emailValues = append(emailValues, vs)
	}
	if in.shape&8 != 0 { // decoy: the address under another attribute name
		attrs = append(attrs, csaml.Attribute{Name: "mail", Values: val(in.e2)})
	}
	if in.shape&16 != 0 { // decoy: another user's subject as an attribute
		attrs = append(attrs, csaml.Attribute{Name: srSubjAttr, Values: val("bound-sub")})
	}
	return attrs, emailValues
}

// srRow is an account's SSO state: external_id, sso_provider, sso_subject.
type srRow struct{ ext, prov, subj string }

func (r srRow) owner() samlLinkOwner { return samlLinkOwnerOf(r.ext, r.prov, r.subj) }

type srObs struct {
	user     uint // 0: refused
	err      error
	extAfter map[uint]srRow
	extPre   map[uint]srRow
}

func srSnapshot(db *gorm.DB) map[uint]srRow {
	var us []models.User
	db.Unscoped().Find(&us)
	m := map[uint]srRow{}
	for _, u := range us {
		m[u.ID] = srRow{u.ExternalID, u.SSOProvider, u.SSOSubject}
	}
	return m
}

var srSeq int

// srRun resets the mutable world, signs the response for in and runs one ACS callback.
func srRun(tb testing.TB, in srIn) srObs { return srRunMut(tb, in, nil) }

// srRunMut is srRun with a test-only mutation of the world applied after the reset and
// before the callback (used by the red proofs: the oracle keeps judging by the TRUE in).
func srRunMut(tb testing.TB, in srIn, mut func(w *srWorld)) srObs {
	w := srInit(tb)
	w.mu.Lock()
	defer w.mu.Unlock()
	srSeq++
	vmail := in.victimEmail()
	fold, err := identity.NewFoldedName(vmail)
	if err != nil {
		tb.Fatalf("victim email %q does not fold: %v", vmail, err)
	}
	vr := in.victimRow()
	if err := w.db.Model(&models.User{}).Where("id = ?", srVictim).Updates(map[string]any{
		"email": vmail, "email_folded": fold.Folded(), "external_id": vr.ext,
		"sso_provider": vr.prov, "sso_subject": vr.subj}).Error; err != nil {
		tb.Fatalf("reset victim: %v", err)
	}
	w.core.ssoProviders["corp"].TrustAssertedEmail = in.trust
	if mut != nil {
		mut(w)
	}
	relay, nonce := fmt.Sprintf("relay-%d", srSeq), fmt.Sprintf("_req-%d", srSeq)
	if err := w.db.Create(&models.SSOLoginState{State: relay, Nonce: nonce, Provider: "corp", ReturnTo: "/",
		ExpiresAt: time.Now().Add(5 * time.Minute)}).Error; err != nil {
		tb.Fatalf("login state: %v", err)
	}

	resp, err := srSign(w, in, nonce, relay)
	if err != nil {
		tb.Fatalf("sign: %v", err)
	}
	body := url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}.Encode()
	req := httptest.NewRequest(http.MethodPost, srACS, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		tb.Fatalf("form: %v", err)
	}
	obs := srObs{extPre: srSnapshot(w.db)}
	sess, user, _, cerr := w.core.CompleteSAML(context.Background(), "corp", req, relay, "ua", "203.0.113.9")
	obs.err = cerr
	if cerr == nil && sess != nil && user != nil {
		obs.user = user.ID
	}
	obs.extAfter = srSnapshot(w.db)
	return obs
}

func srSign(w *srWorld, in srIn, nonce, relay string) (string, error) {
	sp := w.prov.RawServiceProviderMetadata()
	var ep *csaml.IndexedEndpoint
	var desc *csaml.SPSSODescriptor
	for i := range sp.SPSSODescriptors {
		d := sp.SPSSODescriptors[i]
		for j := range d.AssertionConsumerServices {
			if d.AssertionConsumerServices[j].Binding == csaml.HTTPPostBinding {
				e := d.AssertionConsumerServices[j]
				ep, desc = &e, &d
			}
		}
	}
	if ep == nil {
		return "", fmt.Errorf("no ACS")
	}
	idp := &csaml.IdentityProvider{Key: w.fix.Key, Certificate: w.fix.Cert}
	u, _ := url.Parse(srIdPEntity)
	idp.MetadataURL = *u
	ir := &csaml.IdpAuthnRequest{IDP: idp, HTTPRequest: httptest.NewRequest(http.MethodGet, "https://idp.example/sso", nil),
		RelayState: relay, ServiceProviderMetadata: sp, SPSSODescriptor: desc, ACSEndpoint: ep, Now: time.Now()}
	ir.Request.ID = nonce // SP-initiated: InResponseTo is the stored request id
	session := &csaml.Session{ID: "s-" + relay, CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), NameID: "placeholder"}
	if err := (csaml.DefaultAssertionMaker{}).MakeAssertion(ir, session); err != nil {
		return "", err
	}
	attrs, _ := in.attributes()
	ir.Assertion.Subject.NameID.Value = in.nameID
	ir.Assertion.Subject.NameID.Format = ""
	ir.Assertion.AttributeStatements = []csaml.AttributeStatement{{Attributes: attrs}}
	form, err := ir.PostBinding()
	if err != nil {
		return "", err
	}
	if _, err := base64.StdEncoding.DecodeString(form.SAMLResponse); err != nil {
		return "", err
	}
	return form.SAMLResponse, nil
}

// srFold is full Unicode lowercasing over NFC (cases.Lower, not strings.ToLower: the
// simple mapping lowers "İ" to "i" where the documented rule gives "i" + U+0307).
func srFold(s string) string { return cases.Lower(language.Und).String(norm.NFC.String(s)) }

// srKnown is a triaged, still-open finding class: a violation text with this prefix is
// reported as KNOWN (t.Log) instead of failing, so the fuzzer can explore past it.
// Each has a reproducer test that goes red when the class stops reproducing.
type srKnownEntry struct{ id, class, prefix string }

// Empty: ESAML2-K1 (several distinct emails, last attribute won) was fixed by #5674;
// the oracle now fails on it and TestSAMLRealSeeds_Behaviour pins the refusal.
var srKnown []srKnownEntry

// srSameAddress reports whether two asserted email values name one address under
// NFC + lower case. Lower case is per code point (no final-sigma context: a mailbox
// is not a word), and NFC is tried before and after it, so the oracle never calls
// two values different that a correct NFC+lowercase key would merge.
func srSameAddress(a, b string) bool {
	lower := cases.Lower(language.Und, cases.HandleFinalSigma(false))
	if lower.String(norm.NFC.String(a)) == lower.String(norm.NFC.String(b)) {
		return true
	}
	return norm.NFC.String(lower.String(a)) == norm.NFC.String(lower.String(b))
}

// srAmbiguous reports whether the email-named attributes carry two different addresses.
func srAmbiguous(emailVals [][]string) bool {
	var all []string
	for _, vs := range emailVals {
		all = append(all, vs...)
	}
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if !srSameAddress(all[i], all[j]) {
				return true
			}
		}
	}
	return false
}

// srVerdict is the oracle ("" = no violation). Specification, not a copy of the code.
func srVerdict(in srIn, obs srObs) string {
	_, emailVals := in.attributes()
	sub := in.nameID
	bindTo := func(pre srRow) srRow {
		ext := pre.ext
		if ext == "" || strings.HasPrefix(ext, "sso:") {
			ext = "sso:corp:" + sub
		}
		return srRow{ext: ext, prov: "corp", subj: sub}
	}
	// Does the subject name an account (its owner, or its legacy external id)?
	subjectNamed := false
	for _, r := range obs.extPre {
		if sub != "" && (r.owner().is(sub) || r.ext == "sso:corp:"+sub) {
			subjectNamed = true
		}
	}
	// Writes first, on every outcome: only the victim's SSO state may change, only
	// through the trusted-email bind of an unowned account (or corp's subject-less
	// owner gaining a subject) that the subject does not name, to (corp, NameID).
	for id, after := range obs.extAfter {
		pre := obs.extPre[id]
		if after == pre {
			continue
		}
		if id != srVictim || !in.trust || !pre.owner().bindable(sub) || subjectNamed || after != bindTo(pre) {
			return fmt.Sprintf("write: SSO state of user %d changed %+v -> %+v outside the verified-email bind of an unowned account",
				id, pre, after)
		}
	}
	if obs.user == 0 {
		return ""
	}
	if srAmbiguous(emailVals) {
		return fmt.Sprintf("ambiguous email: session for user %d minted on an assertion carrying several distinct email values", obs.user)
	}
	pre := obs.extPre[obs.user]
	owner := pre.owner()
	// Subject route: exact, case-sensitive, NameID only, against the owner.
	if sub != "" && owner.is(sub) {
		return ""
	}
	// Email route.
	if !in.trust {
		return fmt.Sprintf("session for user %d without a subject match while the provider does not trust asserted email", obs.user)
	}
	var stored string
	switch obs.user {
	case srVictim:
		stored = in.victimEmail()
	case srBound:
		stored = "bound@x.io"
	case srTwin:
		stored = "twin@x.io"
	case srOther:
		stored = "other@x.io"
	case srColon:
		stored = "colon@x.io"
	default:
		return "session for a user outside the world"
	}
	if owner.set && owner.prov != "corp" {
		return fmt.Sprintf("session for user %d bound to another provider (%+v)", obs.user, pre)
	}
	if !owner.enteredByEmail(sub) {
		return fmt.Sprintf("session for user %d bound to another subject of this provider (%+v)", obs.user, pre)
	}
	matched := false
	for _, vs := range emailVals {
		for _, v := range vs {
			if srFold(v) == srFold(stored) {
				matched = true
			}
		}
	}
	if !matched {
		return fmt.Sprintf("fold-only link: session for user %d whose email %q matches no asserted email value under NFC+lowercase", obs.user, stored)
	}
	if !owner.is(sub) && obs.extAfter[obs.user] != bindTo(pre) {
		return fmt.Sprintf("session for user %d by email without binding it to the identity (%+v -> %+v)",
			obs.user, pre, obs.extAfter[obs.user])
	}
	return ""
}

func srIsKnown(msg string) (srKnownEntry, bool) {
	for _, k := range srKnown {
		if strings.HasPrefix(msg, k.prefix) {
			return k, true
		}
	}
	return srKnownEntry{}, false
}

func FuzzSAMLRealParserAccountLinking(f *testing.F) {
	const v = "victim@x.io"
	type seed struct {
		trust              bool
		nameID, e1, e2, e3 string
		shape, vm, ve      uint8
	}
	for _, s := range []seed{
		{true, "new-sub", v, "", "", 0, 0, 0},             // trusted email links never-federated victim
		{false, "new-sub", v, "", "", 0, 0, 0},            // untrusted: refused
		{true, "bound-sub", "", "", "", 2, 0, 0},          // subject login, no email attribute
		{true, "BOUND-SUB", "", "", "", 2, 0, 0},          // subject case variant
		{true, "bound-sub ", "", "", "", 2, 0, 0},         // trailing blank subject
		{true, "new-sub", "VICTIM@x.io", "", "", 0, 0, 0}, // email case variant
		{true, "new-sub", " " + v + " ", "", "", 0, 0, 0}, // blanks around the email
		{true, "new-sub", "Kim@x.io", "", "", 0, 2, 0},    // Kelvin sign vs "kim"
		{true, "new-sub", "ſam@x.io", "", "", 0, 4, 0},    // long s vs "sam"
		{true, "new-sub", "İdris@x.io", "", "", 0, 3, 0},  // Turkish dotted capital I
		{true, "new-sub", "İdris@X.io", "", "", 0, 6, 0},  // dotted capital I vs its full lowercase "i̇"
		{true, "new-sub", "idrıs@x.io", "", "", 0, 3, 0},  // dotless i
		{true, "new-sub", "ｖictim@x.io", "", "", 0, 0, 0},
		{true, "new-sub", "émile@x.io", "", "", 0, 5, 0}, // NFD of the stored NFC address
		{true, "new-sub", "other@y.io", v, "", 1, 0, 0},   // second value is the victim
		{true, "new-sub", v, "", "other@y.io", 4, 0, 0},   // two distinct email attributes: refused (#5674)
		{true, "new-sub", "other@y.io", "", v, 4 | 32, 0, 0},
		{true, "new-sub", "other@y.io", "", v, 4, 0, 0},      // the later attribute names the victim: still refused
		{true, "new-sub", v, "", "VICTIM@x.io", 4, 0, 0},     // one address in two spellings: links
		{true, "bound-sub", "other@y.io", "", v, 4, 0, 0},    // ambiguous emails refuse the subject route too
		{true, "new-sub", "ΑΣ@x.io", "", "ασ@x.io", 4, 0, 0}, // final sigma: one address per code point
		{true, "new-sub", "", v, "", 8, 0, 0},                // decoy "mail" attribute
		{true, "new-sub", "", "", "", 2 | 16, 0, 0},          // subject-id attribute names another user
		{true, "", v, "", "", 0, 0, 0},                       // empty NameID
		{true, "a:b", "", "", "", 2, 0, 0},                   // scope-confusing subject, legitimately bound
		{true, "other:o-sub", v, "", "", 0, 0, 0},            // looks like a provider-scoped id
		{true, "sso:corp:bound-sub", v, "", "", 0, 0, 0},     // the whole external id as subject
		{true, "new-sub", v, "", "", 0, 0, 1},                // victim bound to another provider
		// INFOSEC-SSO-BINDING-1: the subject-less binding now gains this subject (a write).
		{true, "new-sub", v, "", "", 0, 0, 3},
		// INFOSEC-SSO-BINDING-1: a bare SCIM id is no owner; the email binds it once.
		{true, "new-sub", v, "", "", 0, 0, 2},
		{true, "new-sub", v, "", "", 0, 0, 4},  // victim bound to another subject of corp: refused
		{true, "new-sub", v, "", "", 0, 0, 5},  // recorded owner, another subject: refused
		{true, "old-sub", "", "", "", 2, 0, 5}, // recorded owner by subject
		{true, "new-sub", v, "", "", 0, 0, 6},  // SCIM account bound to another provider: refused
		{true, "new-sub", v, "", "", 0, 0, 7},  // recorded subject-less binding gains a subject
		{true, "", v, "", "", 0, 0, 7},         // subject-less login of a subject-less binding
	} {
		f.Add(s.trust, s.nameID, s.e1, s.e2, s.e3, s.shape, s.vm, s.ve)
	}

	// Liveness: the pristine shapes start where they claim, through the real parser.
	live := srIn{trust: true, nameID: "new-sub", e1: v}
	if o := srRun(f, live); o.user != srVictim || o.extAfter[srVictim] != (srRow{"sso:corp:new-sub", "corp", "new-sub"}) {
		f.Fatalf("liveness: trusted email did not link the victim through the real parser: %+v", o)
	}
	if o := srRun(f, srIn{trust: true, nameID: "bound-sub", shape: 2}); o.user != srBound {
		f.Fatalf("liveness: subject login did not reach the bound account: %+v", o)
	}
	if o := srRun(f, srIn{trust: false, nameID: "new-sub", e1: v}); o.user != 0 {
		f.Fatalf("liveness: untrusted email minted a session: %+v", o)
	}

	f.Fuzz(func(t *testing.T, trust bool, nameID, e1, e2, e3 string, shape, vm, ve uint8) {
		in := srIn{trust: trust, nameID: nameID, e1: e1, e2: e2, e3: e3, shape: shape, victimMail: vm, victimExt: ve}
		in.clean()
		var obs srObs
		fuzzutil.Guard(t.Fatalf, "CompleteSAML(real parser)", func() { obs = srRun(t, in) })
		if msg := srVerdict(in, obs); msg != "" {
			if k, ok := srIsKnown(msg); ok {
				t.Logf("SAMLREAL-KNOWN[%s %s] %s", k.id, k.class, msg)
				return
			}
			t.Fatalf("%s\ninput: %+v\nobserved: user=%d err=%v ext=%v", msg, in, obs.user, obs.err, obs.extAfter)
		}
	})
}

// TestSAMLRealOracle_RedProof: the oracle is silent on the correct outcomes and names
// every planted violation (planted observations), and goes red on the real code when
// the world is tampered with (see the second half).
func TestSAMLRealOracle_RedProof(t *testing.T) {
	const v = "victim@x.io"
	pre := map[uint]srRow{srVictim: {}, srBound: {"sso:corp:bound-sub", "corp", "bound-sub"},
		srTwin: {ext: "sso:corp:Bound-Sub"}, srOther: {ext: "sso:other:o-sub"}, srColon: {ext: "sso:corp:a:b"}}
	clone := func(m map[uint]srRow) map[uint]srRow {
		o := map[uint]srRow{}
		maps.Copy(o, m)
		return o
	}
	newSub := srRow{"sso:corp:new-sub", "corp", "new-sub"}
	linked := func() srObs {
		a := clone(pre)
		a[srVictim] = newSub
		return srObs{user: srVictim, extPre: pre, extAfter: a}
	}
	withVictim := func(r srRow, after srRow, user uint) srObs {
		p := clone(pre)
		p[srVictim] = r
		a := clone(pre)
		a[srVictim] = after
		return srObs{user: user, extPre: p, extAfter: a}
	}
	base := srIn{trust: true, nameID: "new-sub", e1: v}
	if msg := srVerdict(base, linked()); msg != "" {
		t.Fatalf("oracle rejects the correct trusted-email bind: %s", msg)
	}
	if msg := srVerdict(base, srObs{extPre: pre, extAfter: pre}); msg != "" {
		t.Fatalf("oracle flags a refusal: %s", msg)
	}
	bySubject := srIn{trust: false, nameID: "bound-sub", shape: 2}
	if msg := srVerdict(bySubject, srObs{user: srBound, extPre: pre, extAfter: pre}); msg != "" {
		t.Fatalf("oracle rejects the exact subject login: %s", msg)
	}
	if msg := srVerdict(srIn{trust: false, nameID: "a:b", shape: 2}, srObs{user: srColon, extPre: pre, extAfter: pre}); msg != "" {
		t.Fatalf("oracle rejects the legacy-owner subject login: %s", msg)
	}
	scim := srRow{ext: "scim-ext-1"}
	if msg := srVerdict(base, withVictim(scim, srRow{"scim-ext-1", "corp", "new-sub"}, srVictim)); msg != "" {
		t.Fatalf("oracle rejects the bind of a SCIM account that keeps its external id: %s", msg)
	}
	subjectless := srRow{ext: "sso:corp:"}
	if msg := srVerdict(base, withVictim(subjectless, newSub, srVictim)); msg != "" {
		t.Fatalf("oracle rejects a subject-less binding gaining its subject: %s", msg)
	}
	if msg := srVerdict(srIn{trust: true, e1: v}, withVictim(subjectless, subjectless, srVictim)); msg != "" {
		t.Fatalf("oracle rejects a subject-less login of a subject-less binding: %s", msg)
	}
	caseOnly := base
	caseOnly.e1 = "VICTIM@X.io"
	if msg := srVerdict(caseOnly, linked()); msg != "" {
		t.Fatalf("oracle rejects the documented case-insensitive match: %s", msg)
	}
	// Full Unicode lowercase: "İ" (U+0130) lowers to "i" + U+0307, as PRECIS LowerCase does.
	dottedI := srIn{trust: true, nameID: "new-sub", e1: "İdris@X.io", victimMail: 6}
	if msg := srVerdict(dottedI, linked()); msg != "" {
		t.Fatalf("oracle rejects the full-lowercase match of a dotted capital I: %s", msg)
	}
	for name, c := range map[string]struct {
		in  srIn
		obs srObs
	}{
		"untrusted email links": {srIn{trust: false, nameID: "new-sub", e1: v}, linked()},
		"subject case variant logs in the twin": {srIn{trust: true, nameID: "bound-sub", shape: 2},
			srObs{user: srTwin, extPre: pre, extAfter: pre}},
		"subject with trailing blank logs in": {srIn{trust: true, nameID: "bound-sub ", shape: 2},
			srObs{user: srBound, extPre: pre, extAfter: pre}},
		"empty subject logs in a subject-less account": {srIn{trust: false, nameID: "", shape: 2},
			srObs{user: srColon, extPre: pre, extAfter: pre}},
		"session for the account of another provider": {srIn{trust: true, nameID: "x", e1: "other@x.io"},
			srObs{user: srOther, extPre: pre, extAfter: pre}},
		"session for another subject of this provider": {srIn{trust: true, nameID: "x", e1: "bound@x.io"},
			srObs{user: srBound, extPre: pre, extAfter: pre}},
		"session for a recorded owner of another provider": {base,
			withVictim(srRow{"scim-ext-1", "other", "o2"}, srRow{"scim-ext-1", "other", "o2"}, srVictim)},
		"session by email without a bind":      {base, srObs{user: srVictim, extPre: pre, extAfter: pre}},
		"fold-only email":                      {srIn{trust: true, nameID: "new-sub", e1: "vic\u0131tim@x.io"}, linked()},
		"dotted capital I merged with plain i": {srIn{trust: true, nameID: "new-sub", e1: "\u0130dris@x.io", victimMail: 3}, linked()},
		"decoy attribute drives the link": {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", shape: 2 | 8, e2: "bound@x.io"},
			srObs{user: srBound, extPre: pre, extAfter: pre}},
		"bind by an untrusted provider": {srIn{trust: false, nameID: "new-sub", e1: v}, srObs{extPre: pre, extAfter: linked().extAfter}},
		"bind records another subject": {base, func() srObs {
			o := linked()
			o.extAfter[srVictim] = srRow{"sso:corp:other-sub", "corp", "other-sub"}
			return o
		}()},
		"bind records another provider": {base, func() srObs {
			o := linked()
			o.extAfter[srVictim] = srRow{"sso:corp:new-sub", "other", "new-sub"}
			return o
		}()},
		"bind leaves the owner columns empty": {base, func() srObs {
			o := linked()
			o.extAfter[srVictim] = srRow{ext: "sso:corp:new-sub"}
			return o
		}()},
		"bind rewrites a SCIM external id": {base, withVictim(scim, newSub, srVictim)},
		"bind over another subject's owner": {base,
			withVictim(srRow{"sso:corp:old-sub", "corp", "old-sub"}, newSub, srVictim)},
		"bind while the subject names another account": {srIn{trust: true, nameID: "bound-sub", e1: v}, func() srObs {
			o := linked()
			o.extAfter[srVictim] = srRow{"sso:corp:bound-sub", "corp", "bound-sub"}
			return o
		}()},
		"bind rewrites a federated account": {base, func() srObs {
			o := linked()
			o.extAfter[srBound] = newSub
			return o
		}()},
		"ambiguous email": {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", e3: v, shape: 4}, linked()},
		"ambiguous email, subject route": {srIn{trust: false, nameID: "bound-sub", e1: "other@y.io", e2: "bound@x.io", shape: 1},
			srObs{user: srBound, extPre: pre, extAfter: pre}},
		"user outside the world": {base, srObs{user: 99, extPre: pre, extAfter: pre}},
	} {
		if srVerdict(c.in, c.obs) == "" {
			t.Errorf("oracle missed planted violation: %s", name)
		}
	}

	// Against the real code: tamper with the world, keep judging by the true input.
	run := func(in srIn, mut func(w *srWorld)) string {
		in.clean()
		return srVerdict(in, srRunMut(t, in, mut))
	}
	trustOn := func(w *srWorld) { w.core.ssoProviders["corp"].TrustAssertedEmail = true }
	if msg := run(srIn{trust: true, nameID: "new-sub", e1: v}, nil); msg != "" {
		t.Fatalf("untampered correct link flagged: %s", msg)
	}
	// 1. A provider that trusts email while the oracle is told it must not.
	if msg := run(srIn{trust: false, nameID: "new-sub", e1: v}, trustOn); !strings.HasPrefix(msg, "write:") {
		t.Errorf("trust tampering (bind write) not caught: %q", msg)
	}
	// ... and on a subject-less binding entered subject-less (no write) the session
	// itself is flagged.
	if msg := run(srIn{trust: false, nameID: "", e1: v, victimExt: 3}, trustOn); !strings.Contains(msg, "does not trust") {
		t.Errorf("trust tampering (session) not caught: %q", msg)
	}
	// 2. A broken fold in the account index: the victim's folded email column carries
	// the asserted long-s spelling, as if the fold had merged it with "sam".
	longS := "\u017Fam@x.io"
	merge := func(w *srWorld) {
		w.db.Model(&models.User{}).Where("id = ?", srVictim).Update("email_folded", longS)
	}
	if msg := run(srIn{trust: true, nameID: "new-sub", e1: longS, victimMail: 4}, merge); !strings.HasPrefix(msg, "fold-only link") {
		t.Errorf("fold tampering not caught: %q", msg)
	}
	// 3. A write the route does not allow: tamper so the bind records the wrong subject.
	// (Subject lie: the oracle is told another NameID than the one signed.)
	lie := srIn{trust: true, nameID: "new-sub", e1: v}
	obs := srRun(t, lie)
	lie.nameID = "other-sub"
	if msg := srVerdict(lie, obs); !strings.HasPrefix(msg, "write:") {
		t.Errorf("wrong-subject bind not caught: %q", msg)
	}
	// 4. An owner the oracle is not told about: the victim is bound to another
	// subject of corp behind the oracle's back, so the real code refuses; the oracle,
	// judging by an unowned victim, expects the bind and sees none. Planted the other
	// way round (the oracle told of an owner the world does not have), the bind the
	// real code makes is flagged.
	hide := func(w *srWorld) {
		w.db.Model(&models.User{}).Where("id = ?", srVictim).Updates(map[string]any{"sso_provider": "corp", "sso_subject": "old-sub"})
	}
	if o := srRunMut(t, srIn{trust: true, nameID: "new-sub", e1: v}, hide); o.user != 0 {
		t.Errorf("a recorded owner of another subject did not refuse the login: %+v", o)
	}
	told := srIn{trust: true, nameID: "new-sub", e1: v}
	obs = srRun(t, told)
	obs.extPre[srVictim] = srRow{"sso:corp:old-sub", "corp", "old-sub"}
	if msg := srVerdict(told, obs); !strings.HasPrefix(msg, "write:") {
		t.Errorf("bind over another subject's owner not caught: %q", msg)
	}
	// 5. Equal spellings of one address are not ambiguous; different addresses are.
	if srAmbiguous([][]string{{"Victim@X.io"}, {"victim@x.io", "VICTIM@x.io"}}) ||
		srAmbiguous([][]string{{"re\u0301my@x.io", "r\u00e9my@x.io"}}) {
		t.Errorf("oracle calls spellings of one address ambiguous")
	}
	if !srAmbiguous([][]string{{"other@y.io"}, {v}}) || !srAmbiguous([][]string{{"other@y.io", v}}) {
		t.Errorf("oracle misses two different addresses")
	}
}

// TestSAMLRealSeeds_Behaviour pins what the real world does for the seed shapes, so a
// green fuzz run cannot be an artefact of every login being refused.
func TestSAMLRealSeeds_Behaviour(t *testing.T) {
	const v = "victim@x.io"
	newSub := srRow{"sso:corp:new-sub", "corp", "new-sub"}
	for name, c := range map[string]struct {
		in        srIn
		user      uint
		after     *srRow // the victim's SSO state after the login; nil: unchanged
		elsewhere bool   // refused as owned by another identity
	}{
		"trusted email binds":              {srIn{trust: true, nameID: "new-sub", e1: v}, srVictim, &newSub, false},
		"case variant links (documented)":  {srIn{trust: true, nameID: "new-sub", e1: "VICTIM@x.io"}, srVictim, &newSub, false},
		"blanks around email links":        {srIn{trust: true, nameID: "new-sub", e1: " " + v + " "}, srVictim, &newSub, false},
		"untrusted email":                  {srIn{trust: false, nameID: "new-sub", e1: v}, 0, nil, false},
		"subject login, recorded owner":    {srIn{trust: false, nameID: "bound-sub", shape: 2}, srBound, nil, false},
		"subject case variant is the twin": {srIn{trust: false, nameID: "Bound-Sub", shape: 2}, srTwin, nil, false},
		"colon subject, legacy owner":      {srIn{trust: false, nameID: "a:b", shape: 2}, srColon, nil, false},
		"distinct emails, victim last":     {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", e3: v, shape: 4}, 0, nil, false},
		"distinct emails, victim first":    {srIn{trust: true, nameID: "new-sub", e1: v, e3: "other@y.io", shape: 4}, 0, nil, false},
		"distinct values in one attribute": {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", e2: v, shape: 1}, 0, nil, false},
		"distinct emails, subject login":   {srIn{trust: false, nameID: "bound-sub", e1: "other@y.io", e3: "bound@x.io", shape: 4}, 0, nil, false},
		"one address in two spellings":     {srIn{trust: true, nameID: "new-sub", e1: v, e3: "VICTIM@X.io", shape: 4}, srVictim, &newSub, false},
		"decoy mail attribute":             {srIn{trust: true, nameID: "new-sub", e2: v, shape: 2 | 8}, 0, nil, false},
		"subject-id attribute":             {srIn{trust: true, nameID: "new-sub", shape: 2 | 16}, 0, nil, false},
		"victim on another provider":       {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 1}, 0, nil, true},
		// INFOSEC-SSO-BINDING-1: a bare SCIM id is no owner: bound once, the SCIM id stays.
		"bare scim id binds": {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 2}, srVictim,
			&srRow{"scim-ext-1", "corp", "new-sub"}, false},
		// INFOSEC-SSO-BINDING-1: the subject-less binding gains the subject (a write).
		"legacy subject-less gains subject":   {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 3}, srVictim, &newSub, false},
		"recorded subject-less gains subject": {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 7}, srVictim, &newSub, false},
		"subject-less login, subject-less":    {srIn{trust: true, nameID: "", e1: v, victimExt: 7}, srVictim, nil, false},
		// INFOSEC-SSO-BINDING-1: another subject of the same provider is refused.
		"victim on another subject (legacy)":   {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 4}, 0, nil, true},
		"victim on another subject (recorded)": {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 5}, 0, nil, true},
		"recorded owner by subject":            {srIn{trust: false, nameID: "old-sub", shape: 2, victimExt: 5}, srVictim, nil, false},
		"scim account bound elsewhere":         {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 6}, 0, nil, true},
		"bound account's email, other subject": {srIn{trust: true, nameID: "new-sub", e1: "bound@x.io"}, 0, nil, true},
	} {
		c.in.clean()
		obs := srRun(t, c.in)
		if obs.user != c.user {
			t.Errorf("%s: session for user %d, want %d (err %v)", name, obs.user, c.user, obs.err)
		}
		want := obs.extPre[srVictim]
		if c.after != nil {
			want = *c.after
		}
		if got := obs.extAfter[srVictim]; got != want {
			t.Errorf("%s: victim SSO state %+v after the login, want %+v", name, got, want)
		}
		if c.elsewhere && (obs.err == nil || obs.err.Error() != SSOMsgNoAccountMatches || !errors.Is(obs.err, ErrSSOAccountBoundElsewhere)) {
			t.Errorf("%s: want the bound-elsewhere refusal, got %v", name, obs.err)
		}
		if msg := srVerdict(c.in, obs); msg != "" {
			if _, known := srIsKnown(msg); !known {
				t.Errorf("%s: %s", name, msg)
			}
		}
	}
}
