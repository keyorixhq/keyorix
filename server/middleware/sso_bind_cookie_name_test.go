package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The SSO binding cookie is named with the "__Host-" prefix exactly when it is set
// Secure, so a sibling subdomain cannot plant it over HTTPS; plain HTTP keeps the
// plain name, because browsers reject the prefix on a non-Secure cookie. The names
// are spelled out so the test compiles, and fails at run time, on a tree without
// the prefix.
func TestSSOBindCookie_HostPrefixExactlyWhenSecure(t *testing.T) {
	only := func(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
		t.Helper()
		cs := w.Result().Cookies()
		require.Len(t, cs, 1)
		return cs[0]
	}
	for _, crossSitePost := range []bool{false, true} {
		w := httptest.NewRecorder()
		SetSSOBindCookie(w, "state-1", crossSitePost, true)
		c := only(t, w)
		assert.True(t, strings.HasPrefix(c.Name, "__Host-"), "Secure binding cookie must carry the __Host- prefix, got %q", c.Name)
		assert.Equal(t, "__Host-kx_sso_bind", c.Name)
		// What the prefix requires, or the browser drops the cookie.
		assert.True(t, c.Secure)
		assert.Equal(t, "/", c.Path)
		assert.Empty(t, c.Domain)

		w = httptest.NewRecorder()
		ClearSSOBindCookie(w, crossSitePost, true)
		c = only(t, w)
		assert.Equal(t, "__Host-kx_sso_bind", c.Name, "clear must name the cookie it replaces")
		assert.Negative(t, c.MaxAge)

		w = httptest.NewRecorder()
		SetSSOBindCookie(w, "state-1", crossSitePost, false)
		c = only(t, w)
		assert.Equal(t, "kx_sso_bind", c.Name, "plain HTTP keeps the plain name: browsers reject __Host- without Secure")
		assert.False(t, c.Secure)

		w = httptest.NewRecorder()
		ClearSSOBindCookie(w, crossSitePost, false)
		assert.Equal(t, "kx_sso_bind", only(t, w).Name)
	}
}
