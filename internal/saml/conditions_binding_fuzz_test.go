package saml

// FuzzSAMLConditionsBinding closes the gap the signature-level fuzzers leave: every
// response they mutate loses its signature, and the reference SP they compare against
// deliberately accepts a missing AudienceRestriction. Here each response is genuinely
// signed by the IdP fixture AFTER its Conditions were rewritten, so the only thing that
// can refuse it is Keyorix's own policy:
//
//   - an assertion must carry an AudienceRestriction naming THIS service provider;
//   - an IdP-initiated response (no InResponseTo) is refused unless the provider was
//     configured with AllowIDPInitiated;
//   - an assertion outside its NotBefore / NotOnOrAfter window is refused.
//
// Oracles are deny-direction (a response the policy forbids is never accepted), plus one
// positive control so a provider that refuses everything cannot pass: the unmodified
// response of an IdP-initiated-enabled provider is accepted.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	csaml "github.com/crewjam/saml"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/saml/samltest"
)

const (
	condIDPEntityID = "https://idp.example/entity"
	condSPEntityID  = "https://keyorix.internal/saml/corp/metadata"
	condACSURL      = "https://keyorix.internal/auth/saml/corp/acs"
)

func FuzzSAMLConditionsBinding(f *testing.F) {
	fx, err := samltest.NewIdPFixture(condIDPEntityID)
	if err != nil {
		f.Fatal(err)
	}
	newProvider := func(allowIdP bool) *Provider {
		p, err := NewProvider(Config{
			Name: "corp", IDPMetadataXML: fx.MetadataXML, SPEntityID: condSPEntityID, ACSURL: condACSURL,
			AllowIDPInitiated: allowIdP, EmailAttr: "mail", NameAttr: "cn", GroupsAttr: "eduPersonAffiliation",
		})
		if err != nil {
			f.Fatal(err)
		}
		return p
	}
	providers := map[bool]*Provider{false: newProvider(false), true: newProvider(true)}
	spMeta := providers[true].sp.Metadata()

	var acs *csaml.IndexedEndpoint
	var spssoDescriptor *csaml.SPSSODescriptor
	for i := range spMeta.SPSSODescriptors {
		d := spMeta.SPSSODescriptors[i]
		for j := range d.AssertionConsumerServices {
			if ep := d.AssertionConsumerServices[j]; ep.Binding == csaml.HTTPPostBinding {
				acs, spssoDescriptor = &ep, &d
				break
			}
		}
		if acs != nil {
			break
		}
	}
	if acs == nil {
		f.Fatal("SP metadata advertises no HTTP-POST ACS endpoint")
	}
	idpURL, err := url.Parse(condIDPEntityID)
	if err != nil {
		f.Fatal(err)
	}
	idp := &csaml.IdentityProvider{Key: fx.Key, Certificate: fx.Cert, MetadataURL: *idpURL}

	// sel bit 0: provider allows IdP-initiated. bits 1-2: audience mode (0 = this SP, 1 =
	// no AudienceRestriction, 2 = the fuzzed audience alone, 3 = fuzzed audience then this
	// SP). bit 3: window already over. bit 4: window not started.
	for sel := range 32 {
		f.Add(uint8(sel), "")
		f.Add(uint8(sel), condSPEntityID)
		f.Add(uint8(sel), "https://attacker.example/")
	}
	f.Add(uint8(5), condSPEntityID+" ")
	f.Add(uint8(5), strings.ToUpper(condSPEntityID))
	f.Add(uint8(5), condSPEntityID+"/")

	f.Fuzz(func(t *testing.T, sel uint8, aud string) {
		allowIdP := sel&1 != 0
		audMode := (sel >> 1) & 3
		expired := sel&8 != 0
		notYet := sel&16 != 0
		if len(aud) > 512 {
			return
		}

		now := time.Now()
		idpReq := &csaml.IdpAuthnRequest{
			IDP: idp, HTTPRequest: httptest.NewRequest(http.MethodGet, "https://idp.example/sso", nil),
			RelayState: "r", ServiceProviderMetadata: spMeta, SPSSODescriptor: spssoDescriptor,
			ACSEndpoint: acs, Now: now,
		}
		session := &csaml.Session{ID: "s", CreateTime: now, ExpireTime: now.Add(time.Hour), NameID: "user@corp.example",
			UserEmail: "user@corp.example", UserCommonName: "User", Groups: []string{"g"}}
		if err := (csaml.DefaultAssertionMaker{}).MakeAssertion(idpReq, session); err != nil {
			return
		}
		cond := idpReq.Assertion.Conditions
		if cond == nil {
			t.Fatal("fixture assertion has no Conditions")
		}
		switch audMode {
		case 1:
			cond.AudienceRestrictions = nil
		case 2:
			cond.AudienceRestrictions = []csaml.AudienceRestriction{{Audience: csaml.Audience{Value: aud}}}
		case 3:
			cond.AudienceRestrictions = []csaml.AudienceRestriction{
				{Audience: csaml.Audience{Value: aud}},
				{Audience: csaml.Audience{Value: condSPEntityID}},
			}
		}
		if expired {
			cond.NotBefore = now.Add(-2 * time.Hour)
			cond.NotOnOrAfter = now.Add(-time.Hour)
		}
		if notYet {
			cond.NotBefore = now.Add(time.Hour)
			cond.NotOnOrAfter = now.Add(2 * time.Hour)
		}
		form, err := idpReq.PostBinding()
		if err != nil {
			return
		}
		body := url.Values{"SAMLResponse": {form.SAMLResponse}}.Encode()
		req := httptest.NewRequest(http.MethodPost, condACSURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := req.ParseForm(); err != nil {
			return
		}

		var info *AssertionInfo
		var perr error
		fuzzutil.Guard(t.Fatalf, "saml.Provider.ParseResponse(conditions)", func() {
			info, perr = providers[allowIdP].ParseResponse(req, nil)
		})

		cleanAud := aud != "" && aud == strings.TrimSpace(aud) && xmlSurvivesRoundTrip(aud)
		audienceOK := audMode == 0 || audMode == 3 || (audMode == 2 && cleanAud && aud == condSPEntityID)
		mustRefuse := !allowIdP || !audienceOK || expired || notYet
		if mustRefuse && perr == nil {
			t.Fatalf("POLICY BYPASS: accepted a signed response (allowIdP=%v audienceMode=%d aud=%q expired=%v notYet=%v) that policy refuses; subject=%q",
				allowIdP, audMode, aud, expired, notYet, info.Subject)
		}
		if allowIdP && audMode == 0 && !expired && !notYet && perr != nil {
			t.Fatalf("positive control failed: an untouched signed IdP-initiated response was refused: %v", perr)
		}
	})
}
