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
// Readings taken where the code's rule is not stated (each is a question to the owner,
// not a verdict):
//   - Subject: the NameID text, byte for byte (CompleteSAML never trims it); the
//     account route is the stored external id "sso:corp:<NameID>", compared exactly.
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
// OIDC, replicas racing the claim, Postgres key collation (sqlite only), XML-invalid
// characters (the harness drops them: the XML encoder cannot carry them, so they
// cannot reach the parser at all), and any IdP behaviour beyond the assertion shapes
// listed above.

import (
	"context"
	"encoding/base64"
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
	srBound  = uint(2) // sso:corp:bound-sub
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
	for _, u := range []struct {
		id         uint
		user, mail string
		ext        string
	}{
		{srBound, "bound", "bound@x.io", ssoExternalID("corp", "bound-sub")},
		{srTwin, "twin", "twin@x.io", ssoExternalID("corp", "Bound-Sub")},
		{srOther, "other", "other@x.io", ssoExternalID("other", "o-sub")},
		{srColon, "colon", "colon@x.io", ssoExternalID("corp", "a:b")},
		{srVictim, "victim", "victim@x.io", ""},
	} {
		row := &models.User{ID: u.id, Username: u.user, UsernameFolded: u.user, Email: u.mail,
			EmailFolded: u.mail, ExternalID: u.ext, AccountState: AccountActive, IsActive: true}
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

func (in srIn) victimExtID() string {
	switch in.victimExt % 5 {
	case 0:
		return ""
	case 1:
		return ssoExternalID("other", "victim-sub")
	case 2:
		return "scim-ext-1"
	case 3:
		return ssoExternalID("corp", "") // subject-less earlier claim
	default:
		return ssoExternalID("corp", "old-sub")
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

type srObs struct {
	user     uint // 0: refused
	err      error
	extAfter map[uint]string
	extPre   map[uint]string
}

func srSnapshot(db *gorm.DB) map[uint]string {
	var us []models.User
	db.Unscoped().Find(&us)
	m := map[uint]string{}
	for _, u := range us {
		m[u.ID] = u.ExternalID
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
	if err := w.db.Model(&models.User{}).Where("id = ?", srVictim).Updates(map[string]any{
		"email": vmail, "email_folded": fold.Folded(), "external_id": in.victimExtID()}).Error; err != nil {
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
	// Writes first, on every outcome: only the victim's never-federated external id may
	// change, to "sso:corp:<NameID>", only through the trusted-email route.
	for id, after := range obs.extAfter {
		pre := obs.extPre[id]
		if after == pre {
			continue
		}
		if id != srVictim || pre != "" || after != ssoExternalID("corp", in.nameID) || !in.trust {
			return fmt.Sprintf("write: external_id of user %d changed %q -> %q outside the first-federation route", id, pre, after)
		}
	}
	if obs.user == 0 {
		return ""
	}
	if srAmbiguous(emailVals) {
		return fmt.Sprintf("ambiguous email: session for user %d minted on an assertion carrying several distinct email values", obs.user)
	}
	pre := obs.extPre[obs.user]
	// Subject route: exact, case-sensitive, NameID only.
	if in.nameID != "" && pre == ssoExternalID("corp", in.nameID) {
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
	if pre != "" && !strings.HasPrefix(pre, "sso:corp:") && strings.HasPrefix(pre, "sso:") {
		return fmt.Sprintf("session for user %d bound to another provider (%q)", obs.user, pre)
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
		{true, "new-sub", v, "", "", 0, 0, 3},                // victim stamped by an earlier subject-less claim
		{true, "new-sub", v, "", "", 0, 0, 2},                // bare SCIM id
	} {
		f.Add(s.trust, s.nameID, s.e1, s.e2, s.e3, s.shape, s.vm, s.ve)
	}

	// Liveness: the pristine shapes start where they claim, through the real parser.
	live := srIn{trust: true, nameID: "new-sub", e1: v}
	if o := srRun(f, live); o.user != srVictim || o.extAfter[srVictim] != "sso:corp:new-sub" {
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
	pre := map[uint]string{srVictim: "", srBound: "sso:corp:bound-sub", srTwin: "sso:corp:Bound-Sub", srOther: "sso:other:o-sub", srColon: "sso:corp:a:b"}
	clone := func(m map[uint]string) map[uint]string {
		o := map[uint]string{}
		maps.Copy(o, m)
		return o
	}
	linked := func() srObs {
		a := clone(pre)
		a[srVictim] = "sso:corp:new-sub"
		return srObs{user: srVictim, extPre: pre, extAfter: a}
	}
	base := srIn{trust: true, nameID: "new-sub", e1: v}
	if msg := srVerdict(base, linked()); msg != "" {
		t.Fatalf("oracle rejects the correct trusted-email link: %s", msg)
	}
	if msg := srVerdict(base, srObs{extPre: pre, extAfter: pre}); msg != "" {
		t.Fatalf("oracle flags a refusal: %s", msg)
	}
	bySubject := srIn{trust: false, nameID: "bound-sub", shape: 2}
	if msg := srVerdict(bySubject, srObs{user: srBound, extPre: pre, extAfter: pre}); msg != "" {
		t.Fatalf("oracle rejects the exact subject login: %s", msg)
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
		"fold-only email":                      {srIn{trust: true, nameID: "new-sub", e1: "vic\u0131tim@x.io"}, linked()},
		"dotted capital I merged with plain i": {srIn{trust: true, nameID: "new-sub", e1: "\u0130dris@x.io", victimMail: 3}, linked()},
		"decoy attribute drives the link": {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", shape: 2 | 8, e2: "bound@x.io"},
			srObs{user: srBound, extPre: pre, extAfter: pre}},
		"claim by an untrusted provider": {srIn{trust: false, nameID: "new-sub", e1: v}, srObs{extPre: pre, extAfter: linked().extAfter}},
		"claim stamps another subject": {base, func() srObs {
			o := linked()
			o.extAfter[srVictim] = "sso:corp:other-sub"
			return o
		}()},
		"claim rewrites a federated account": {base, func() srObs {
			o := linked()
			o.extAfter[srBound] = "sso:corp:new-sub"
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
		t.Errorf("trust tampering (claim write) not caught: %q", msg)
	}
	// ... and on an already-federated account (no claim write) the session itself is flagged.
	if msg := run(srIn{trust: false, nameID: "new-sub", e1: v, victimExt: 4}, trustOn); !strings.Contains(msg, "does not trust") {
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
	// 3. A write the route does not allow: tamper so the claim stamps are wrong.
	// (Subject lie: the oracle is told another NameID than the one signed.)
	lie := srIn{trust: true, nameID: "new-sub", e1: v}
	obs := srRun(t, lie)
	lie.nameID = "other-sub"
	if msg := srVerdict(lie, obs); !strings.HasPrefix(msg, "write:") {
		t.Errorf("wrong-subject claim not caught: %q", msg)
	}
	// 4. Equal spellings of one address are not ambiguous; different addresses are.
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
	for name, c := range map[string]struct {
		in   srIn
		user uint
	}{
		"trusted email links":              {srIn{trust: true, nameID: "new-sub", e1: v}, srVictim},
		"case variant links (documented)":  {srIn{trust: true, nameID: "new-sub", e1: "VICTIM@x.io"}, srVictim},
		"blanks around email links":        {srIn{trust: true, nameID: "new-sub", e1: " " + v + " "}, srVictim},
		"untrusted email":                  {srIn{trust: false, nameID: "new-sub", e1: v}, 0},
		"subject login":                    {srIn{trust: false, nameID: "bound-sub", shape: 2}, srBound},
		"subject case variant is the twin": {srIn{trust: false, nameID: "Bound-Sub", shape: 2}, srTwin},
		"colon subject":                    {srIn{trust: false, nameID: "a:b", shape: 2}, srColon},
		"distinct emails, victim last":     {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", e3: v, shape: 4}, 0},
		"distinct emails, victim first":    {srIn{trust: true, nameID: "new-sub", e1: v, e3: "other@y.io", shape: 4}, 0},
		"distinct values in one attribute": {srIn{trust: true, nameID: "new-sub", e1: "other@y.io", e2: v, shape: 1}, 0},
		"distinct emails, subject login":   {srIn{trust: false, nameID: "bound-sub", e1: "other@y.io", e3: "bound@x.io", shape: 4}, 0},
		"one address in two spellings":     {srIn{trust: true, nameID: "new-sub", e1: v, e3: "VICTIM@X.io", shape: 4}, srVictim},
		"decoy mail attribute":             {srIn{trust: true, nameID: "new-sub", e2: v, shape: 2 | 8}, 0},
		"subject-id attribute":             {srIn{trust: true, nameID: "new-sub", shape: 2 | 16}, 0},
		"victim on another provider":       {srIn{trust: true, nameID: "new-sub", e1: v, victimExt: 1}, 0},
	} {
		c.in.clean()
		obs := srRun(t, c.in)
		if obs.user != c.user {
			t.Errorf("%s: session for user %d, want %d (err %v)", name, obs.user, c.user, obs.err)
		}
		if msg := srVerdict(c.in, obs); msg != "" {
			if _, known := srIsKnown(msg); !known {
				t.Errorf("%s: %s", name, msg)
			}
		}
	}
}
