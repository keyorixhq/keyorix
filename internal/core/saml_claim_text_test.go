package core

// KXSAN-5 item 2, SAML half: what an assertion's email and display-name attributes (and the
// NameID) become when an IdP sends line breaks, bidirectional formatting characters or very
// long text on the auto-provision path (CompleteSAML -> provisionSSOUser, sso.go).
//
// The IdP is the in-process samltest fixture the neighbouring SAML tests use, with the
// real internal/saml parser and a real in-memory sqlite store: no network, no accounts.
// Hostile strings are built in code. XML 1.0 cannot carry most control characters, so over
// SAML the reachable shapes are: a line feed, a tab, bidirectional formatting characters and
// long text; the control characters are covered on the OIDC path (sso_claim_text_test.go).
//
// Recorded behaviour, pinned so a later change is deliberate:
//   - email: refused when it holds a line feed, tab or bidirectional character
//     (identity.NewFoldedName); nothing is created.
//   - display name: stored as sent (trimmed only), the same gap as on the OIDC path.
//   - username: [a-z0-9] only.

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	csaml "github.com/crewjam/saml"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const srDisplayNameAttr = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/displayname"

func srClaimSign(t *testing.T, w *srWorld, nonce, relay, nameID string, attrs []csaml.Attribute) string {
	t.Helper()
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
	require.NotNil(t, ep, "no ACS endpoint")
	idp := &csaml.IdentityProvider{Key: w.fix.Key, Certificate: w.fix.Cert}
	u, _ := url.Parse(srIdPEntity)
	idp.MetadataURL = *u
	ir := &csaml.IdpAuthnRequest{IDP: idp, HTTPRequest: httptest.NewRequest(http.MethodGet, "https://idp.example/sso", nil),
		RelayState: relay, ServiceProviderMetadata: sp, SPSSODescriptor: desc, ACSEndpoint: ep, Now: time.Now()}
	ir.Request.ID = nonce
	session := &csaml.Session{ID: "s-" + relay, CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), NameID: "placeholder"}
	require.NoError(t, (csaml.DefaultAssertionMaker{}).MakeAssertion(ir, session))
	ir.Assertion.Subject.NameID.Value = nameID
	ir.Assertion.Subject.NameID.Format = ""
	ir.Assertion.AttributeStatements = []csaml.AttributeStatement{{Attributes: attrs}}
	form, err := ir.PostBinding()
	require.NoError(t, err)
	_, err = base64.StdEncoding.DecodeString(form.SAMLResponse)
	require.NoError(t, err)
	return form.SAMLResponse
}

// srClaimRun provisions through one assertion and returns the created user (nil when the
// login was refused) and the error.
func srClaimRun(t *testing.T, nameID, email, display string) (*models.User, error) {
	t.Helper()
	w, err := srNewWorld()
	require.NoError(t, err)
	p := w.core.ssoProviders["corp"]
	p.AutoProvision, p.TrustAssertedEmail = true, true
	var role models.Role
	if w.db.Where("name = ?", ssoDefaultRole).First(&role).Error != nil {
		require.NoError(t, w.db.Create(&models.Role{Name: ssoDefaultRole}).Error)
	}
	relay, nonce := "relay-claim", "_req-claim"
	require.NoError(t, w.db.Create(&models.SSOLoginState{State: relay, Nonce: nonce, Provider: "corp", ReturnTo: "/",
		ExpiresAt: time.Now().Add(5 * time.Minute)}).Error)
	val := func(v string) []csaml.AttributeValue { return []csaml.AttributeValue{{Type: "xs:string", Value: v}} }
	attrs := []csaml.Attribute{{Name: srEmailAttr, Values: val(email)}, {Name: srDisplayNameAttr, Values: val(display)}}
	resp := srClaimSign(t, w, nonce, relay, nameID, attrs)
	req := httptest.NewRequest(http.MethodPost, srACS, strings.NewReader(url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, req.ParseForm())
	_, user, _, cerr := w.core.CompleteSAML(context.Background(), "corp", req, relay, "ua", "203.0.113.9")
	if cerr != nil {
		var n int64
		require.NoError(t, w.db.Model(&models.User{}).Where("email = ?", email).Count(&n).Error)
		require.Zero(t, n, "a refused login must leave no account for that email")
		return nil, cerr
	}
	return user, nil
}

func srClaimForms() map[string]string {
	return map[string]string{
		"line-feed":     "a" + string(rune(0x0a)) + "Subject: x",
		"tab":           "a" + string(rune(0x09)) + "b",
		"bidi-override": "a" + string(rune(0x202e)) + "b",
		"bidi-isolate":  "a" + string(rune(0x2066)) + "b",
	}
}

func TestSAMLClaims_EmailWithUnsafeText_Refused(t *testing.T) {
	for label, bad := range srClaimForms() {
		t.Run(label, func(t *testing.T) {
			user, err := srClaimRun(t, "sub-"+label, "ada"+bad+"@x.io", "Ada")
			require.Error(t, err)
			require.Nil(t, user)
		})
	}
}

func TestSAMLClaims_DisplayNameStoredAsSent(t *testing.T) {
	for label, bad := range srClaimForms() {
		t.Run(label, func(t *testing.T) {
			name := "Ada" + bad + "Lovelace"
			user, err := srClaimRun(t, "sub-"+label, "ada@x.io", name)
			require.NoError(t, err)
			require.NotNil(t, user)
			require.Equal(t, strings.TrimSpace(name), user.DisplayName,
				"the display name is expected to be stored as sent today")
			for _, r := range user.Username {
				require.True(t, r >= 'a' && r <= 'z' || r >= '0' && r <= '9', "username %q holds %q", user.Username, r)
			}
		})
	}
}

func TestSAMLClaims_VeryLongEmailAndName(t *testing.T) {
	long := strings.Repeat("a", 5000)
	user, err := srClaimRun(t, "sub-long", long+"@x.io", long)
	if err != nil {
		return // refused: nothing stored (asserted in srClaimRun)
	}
	require.LessOrEqual(t, len(user.Username), 64, "the derived username must stay bounded")
	t.Logf("accepted: display name length %d, email length %d", len(user.DisplayName), len(user.Email))
}
