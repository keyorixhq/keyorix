// sso_binding_test.go: an SSO login is accepted only from the browser that began
// it (sso_binding.go). The attack is login CSRF: an attacker begins a login, signs
// in at the IdP as themself, withholds the final redirect and gets a victim's
// browser to deliver the attacker's code+state (OIDC) or SAMLResponse+RelayState
// (SAML), which would sign the victim's browser in as the attacker.
//
// The tests drive the real Begin handler and use the cookie it actually sets, so
// they fail if Begin stops binding, not only if the callback stops checking.
package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/keyorixhq/keyorix/internal/core"
	samlpkg "github.com/keyorixhq/keyorix/internal/saml"
	"github.com/keyorixhq/keyorix/internal/saml/samltest"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// bindingCookieName is spelled out here, not taken from the handler, so these tests
// compile and fail at run time against a tree without the binding.
const bindingCookieName = "kx_sso_bind"

func bindCookieOf(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == bindingCookieName {
			return c
		}
	}
	return nil
}

func sessionCookieOf(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "kx_session" && c.Value != "" {
			return c
		}
	}
	return nil
}

// oidcBindingFixture is a working OIDC provider whose token endpoint returns a valid
// id_token for the nonce of the one login it has begun.
type oidcBindingFixture struct {
	h      *AuthHandler
	state  string
	begin  *httptest.ResponseRecorder
	reqURL string
	name   string
}

func newOIDCBindingFixture(t *testing.T) *oidcBindingFixture {
	t.Helper()
	cs := freshCoreS12(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	const name = "testoidc_binding"
	p := &core.SSOProvider{
		Name: name, Issuer: "https://idp.test.example", ClientID: "test-client-id",
		CompleteURL: "https://app.example.com/sso/complete",
		HTTPClient:  &http.Client{},
		OAuth: &oauth2.Config{
			ClientID:    "test-client-id",
			Endpoint:    oauth2.Endpoint{AuthURL: "https://idp.test.example/authorize", TokenURL: "https://idp.test.example/token"},
			RedirectURL: fmt.Sprintf("https://app.example.com/auth/sso/%s/callback", name),
			Scopes:      []string{"openid", "email"},
		},
	}
	cs.SetSSOProviders(map[string]*core.SSOProvider{name: p}, staticJWKSResolver{key: &key.PublicKey})
	h := NewAuthHandler(cs, false)

	begin := httptest.NewRecorder()
	h.BeginSSO(begin, withChiParam(httptest.NewRequest(http.MethodGet, "/auth/sso/"+name+"/login", nil), "provider", name))
	require.Equal(t, http.StatusFound, begin.Code)
	authURL, err := url.Parse(begin.Header().Get("Location"))
	require.NoError(t, err)
	state, nonce := authURL.Query().Get("state"), authURL.Query().Get("nonce")
	require.NotEmpty(t, state)

	idToken := signSSOToken(t, key, jwt.MapClaims{
		"iss": p.Issuer, "aud": "test-client-id", "sub": "idp-subject-binding",
		"email": "binding@x.io", "email_verified": true, "nonce": nonce,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, idToken)
	}))
	t.Cleanup(ts.Close)
	p.OAuth.Endpoint.TokenURL = ts.URL
	_, err = cs.CreateUser(t.Context(), &core.CreateUserRequest{
		Username: "bindinguser", Email: "binding@x.io", DisplayName: "Binding", Password: "pw-Aa1!aaaa-longenough",
	})
	require.NoError(t, err)
	return &oidcBindingFixture{
		h: h, state: state, begin: begin, name: name,
		reqURL: fmt.Sprintf("/auth/sso/%s/callback?code=authcode&state=%s", name, url.QueryEscape(state)),
	}
}

func (f *oidcBindingFixture) callback(cookie *http.Cookie) *httptest.ResponseRecorder {
	req := withChiParam(httptest.NewRequest(http.MethodGet, f.reqURL, nil), "provider", f.name)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.h.CompleteSSO(w, req)
	return w
}

func TestSSOBinding_OIDC_BeginSetsTheBindingCookie(t *testing.T) {
	f := newOIDCBindingFixture(t)
	c := bindCookieOf(t, f.begin)
	require.NotNil(t, c, "Begin must bind the login to the browser with a cookie")
	assert.Equal(t, f.state, c.Value)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite, "the OIDC callback is a top-level GET, which Lax accompanies")
	assert.Positive(t, c.MaxAge)
}

func TestSSOBinding_OIDC_ForeignBrowserIsRefusedAndTheStateIsNotBurned(t *testing.T) {
	f := newOIDCBindingFixture(t)

	// The victim's browser: it never began this login, so it has no cookie.
	w := f.callback(nil)
	require.Equal(t, http.StatusFound, w.Code)
	assert.Contains(t, w.Header().Get("Location"), "error=")
	assert.Nil(t, sessionCookieOf(w), "no session may be issued to a browser that did not begin the login")

	// A browser holding the cookie of some other login is refused the same way.
	w = f.callback(&http.Cookie{Name: bindingCookieName, Value: "another-logins-state"})
	assert.Contains(t, w.Header().Get("Location"), "error=")
	assert.Nil(t, sessionCookieOf(w))

	// The refusals did not consume the state: the browser that began the login still completes it.
	w = f.callback(bindCookieOf(t, f.begin))
	require.Equal(t, http.StatusFound, w.Code)
	assert.NotContains(t, w.Header().Get("Location"), "error=")
	assert.NotNil(t, sessionCookieOf(w), "the browser that began the login must still get its session")

	// The binding ends with the login.
	cleared := bindCookieOf(t, w)
	require.NotNil(t, cleared)
	assert.Negative(t, cleared.MaxAge)
}

func samlBindingProvider(t *testing.T, tls bool) (*AuthHandler, *core.KeyorixCore) {
	t.Helper()
	skipUnderFIPS140Only(t, "samltest's IdP fixture builds its response with SHA-1, which crypto/sha1 refuses; the SP code under test is unaffected")
	const idpEntityID = "https://idp.example/entity"
	fx, err := samltest.NewIdPFixture(idpEntityID)
	require.NoError(t, err)
	p, err := samlpkg.NewProvider(samlpkg.Config{
		Name: "corp", IDPMetadataXML: fx.MetadataXML,
		SPEntityID: "https://keyorix.internal/saml/corp/metadata", ACSURL: "https://keyorix.internal/auth/saml/corp/acs",
		EmailAttr: "mail", GroupsAttr: "eduPersonAffiliation",
	})
	require.NoError(t, err)
	cs, _ := freshCoreS12WithAdmin(t)
	cs.SetSSOProviders(map[string]*core.SSOProvider{
		"corp": {Name: "corp", Type: "saml", SAML: p, CompleteURL: "https://app.example/auth/sso/complete"},
	}, nil)
	return NewAuthHandler(cs, tls), cs
}

// The real SAML library puts our RelayState in the redirect; the cookie must carry it.
func TestSSOBinding_SAML_BeginBindsTheRealRelayState(t *testing.T) {
	h, _ := samlBindingProvider(t, true)
	w := httptest.NewRecorder()
	h.BeginSAML(w, withChiParam(httptest.NewRequest(http.MethodGet, "/auth/saml/corp/login", nil), "provider", "corp"))
	require.Equal(t, http.StatusFound, w.Code)
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	relay := loc.Query().Get("RelayState")
	require.NotEmpty(t, relay, "the IdP redirect carries our RelayState")

	c := bindCookieOf(t, w)
	require.NotNil(t, c)
	assert.Equal(t, relay, c.Value)
	assert.True(t, c.HttpOnly)
	// The ACS is a cross-site POST from the IdP: only SameSite=None (which needs Secure) accompanies it.
	assert.Equal(t, http.SameSiteNoneMode, c.SameSite)
	assert.True(t, c.Secure)
}

func TestSSOBinding_SAML_PlainHTTPFallsBackToLax(t *testing.T) {
	h, _ := samlBindingProvider(t, false)
	w := httptest.NewRecorder()
	h.BeginSAML(w, withChiParam(httptest.NewRequest(http.MethodGet, "/auth/saml/corp/login", nil), "provider", "corp"))
	require.Equal(t, http.StatusFound, w.Code)
	c := bindCookieOf(t, w)
	require.NotNil(t, c)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite, "browsers drop SameSite=None without Secure")
	assert.False(t, c.Secure)
}

func TestSSOBinding_SAML_ForeignBrowserIsRefusedBeforeTheStateIsConsumed(t *testing.T) {
	h, cs := samlBindingProvider(t, true)
	begin := httptest.NewRecorder()
	h.BeginSAML(begin, withChiParam(httptest.NewRequest(http.MethodGet, "/auth/saml/corp/login", nil), "provider", "corp"))
	require.Equal(t, http.StatusFound, begin.Code)
	relay := bindCookieOf(t, begin).Value

	acs := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		body := url.Values{"RelayState": {relay}, "SAMLResponse": {"stub"}}.Encode()
		req := withChiParam(httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", strings.NewReader(body)), "provider", "corp")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.CompleteSAML(w, req)
		return w
	}

	// No cookie, and the cookie of another login: refused with the binding's own sentence.
	for _, c := range []*http.Cookie{nil, {Name: bindingCookieName, Value: "another-logins-relay"}} {
		w := acs(c)
		require.Equal(t, http.StatusFound, w.Code)
		assert.Contains(t, w.Header().Get("Location"), url.QueryEscape("This sign-in was not started in this browser"))
		assert.Nil(t, sessionCookieOf(w))
	}

	// The state row is still there: the refusals ran before core consumed it. (A stub
	// SAMLResponse then fails in core for its own reason, not for the missing state.)
	st, err := cs.Storage().ConsumeSSOLoginState(t.Context(), relay)
	require.NoError(t, err, "a foreign browser must not be able to burn the pending login")
	assert.Equal(t, "corp", st.Provider)
}

// COOKIE-SECURE-1 for the binding cookie: Secure (and so SameSite=None for SAML)
// follows middleware.RequestIsHTTPS, i.e. a trusted proxy's X-Forwarded-Proto, and a
// forged header from an untrusted peer changes nothing.
func TestSSOBinding_SAML_SecureFollowsTrustedProxy(t *testing.T) {
	h, _ := samlBindingProvider(t, false)
	begin := func(peer string) *http.Cookie {
		req := withChiParam(httptest.NewRequest(http.MethodGet, "/auth/saml/corp/login", nil), "provider", "corp")
		req.RemoteAddr = peer + ":4321"
		req.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		customMiddleware.ClientIP([]string{"10.1.1.1"})(http.HandlerFunc(h.BeginSAML)).ServeHTTP(w, req)
		require.Equal(t, http.StatusFound, w.Code)
		c := bindCookieOf(t, w)
		require.NotNil(t, c)
		return c
	}
	trusted := begin("10.1.1.1")
	assert.True(t, trusted.Secure)
	assert.Equal(t, http.SameSiteNoneMode, trusted.SameSite)

	forged := begin("203.0.113.9")
	assert.False(t, forged.Secure, "a forged X-Forwarded-Proto from an untrusted peer must not set Secure")
	assert.Equal(t, http.SameSiteLaxMode, forged.SameSite)
}

// The login page shows only the SSO error sentences on its allowlist and replaces
// any other text with a generic "SSO sign-in failed" (web/src/utils/ssoError.ts), so
// a refused browser would get no next step if the binding's sentence were missing
// there. This reads the allowlist as source: it checks that the exact sentence is a
// quoted literal in the file, not that the SPA renders it (ssoError.test.ts does).
func TestSSOBinding_RefusalSentenceIsOnTheSPAAllowlist(t *testing.T) {
	path := filepath.Join("..", "..", "..", "web", "src", "utils", "ssoError.ts")
	src, err := os.ReadFile(path) // #nosec G304 -- fixed path inside this repository
	require.NoError(t, err, "read the SPA SSO error allowlist")
	assert.Contains(t, string(src), "'"+errSSONotThisBrowser+"'",
		"errSSONotThisBrowser must be listed verbatim in KNOWN_SSO_ERRORS in %s, or the login page hides it", path)
}
