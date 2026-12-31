package handlers

// Over HTTPS the binding cookie is "__Host-kx_sso_bind", which only this exact host
// can set. A sibling subdomain can still set a Domain cookie named plain
// "kx_sso_bind" for this host; such a planted cookie must not bind a login over
// HTTPS, even when it carries the state the attacker makes the victim deliver.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSSOBinding_OIDC_PlantedPlainNameCookieIsRefusedOverHTTPS(t *testing.T) {
	f := newOIDCBindingFixture(t)
	callback := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		// An https target sets r.TLS, so RequestIsHTTPS is true for this request.
		req := withChiParam(httptest.NewRequest(http.MethodGet, "https://keyorix.example"+f.reqURL, nil), "provider", f.name)
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		f.h.CompleteSSO(w, req)
		return w
	}

	w := callback(&http.Cookie{Name: bindingCookieName, Value: f.state})
	require.Equal(t, http.StatusFound, w.Code)
	assert.Contains(t, w.Header().Get("Location"), url.QueryEscape("This sign-in was not started in this browser"))
	assert.Nil(t, sessionCookieOf(w), "a plain-name cookie must not bind a login over HTTPS")

	// The refusal did not consume the state, and the __Host- cookie binds.
	w = callback(&http.Cookie{Name: bindingHostCookieName, Value: f.state})
	require.Equal(t, http.StatusFound, w.Code)
	assert.NotContains(t, w.Header().Get("Location"), "error=")
	assert.NotNil(t, sessionCookieOf(w))
}

func TestSSOBinding_SAML_PlantedPlainNameCookieIsRefusedOverHTTPS(t *testing.T) {
	h, cs := samlBindingProvider(t, true)
	begin := httptest.NewRecorder()
	h.BeginSAML(begin, withChiParam(httptest.NewRequest(http.MethodGet, "/auth/saml/corp/login", nil), "provider", "corp"))
	require.Equal(t, http.StatusFound, begin.Code)
	set := bindCookieOf(t, begin)
	require.NotNil(t, set)
	assert.Equal(t, bindingHostCookieName, set.Name, "over HTTPS Begin sets the __Host- cookie")
	relay := set.Value

	acs := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		body := url.Values{"RelayState": {relay}, "SAMLResponse": {"stub"}}.Encode()
		req := withChiParam(httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", strings.NewReader(body)), "provider", "corp")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.CompleteSAML(w, req)
		return w
	}
	w := acs(&http.Cookie{Name: bindingCookieName, Value: relay})
	require.Equal(t, http.StatusFound, w.Code)
	assert.Contains(t, w.Header().Get("Location"), url.QueryEscape("This sign-in was not started in this browser"))
	assert.Nil(t, sessionCookieOf(w))

	// The refusal ran before core consumed the state.
	st, err := cs.Storage().ConsumeSSOLoginState(t.Context(), relay)
	require.NoError(t, err, "a planted cookie must not be able to burn the pending login")
	assert.Equal(t, "corp", st.Provider)
}
