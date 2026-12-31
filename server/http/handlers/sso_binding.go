package handlers

// sso_binding.go binds an SSO login to the browser that began it (login CSRF).
//
// The OIDC `state` and the SAML RelayState are stored server-side and single-use,
// but on their own they only prove "someone began this login", not "this browser
// did". An attacker could begin a login, sign in at the IdP as themself, withhold
// the final redirect and make a victim's browser deliver that code/state (or POST
// that SAMLResponse/RelayState) to the callback or ACS; the victim's browser would
// then hold a session for the attacker's account.
//
// Begin therefore sets a short-lived HttpOnly cookie whose value is the state, and
// the callback / ACS accept the login only from a browser that presents the cookie
// with the same value. The check runs before the stored state is consumed, so a
// request from the wrong browser cannot burn the legitimate user's pending login.
//
// What this does not do: it does not stop a party who can set cookies for this
// host (a sibling subdomain, a plain-HTTP hop) from planting their own state in
// the victim's browser. The session-bound CSRF token has the same limit and the
// same mitigation (TLS, no untrusted sibling origins).

import (
	"crypto/subtle"
	"net/http"
	"net/url"

	"github.com/keyorixhq/keyorix/server/middleware"
)

// ssoBindCookieName is the cookie that carries the browser binding (built in
// middleware/session_cookie.go with the other cookies). One cookie serves OIDC and
// SAML: a browser has one login in flight at a time, and a second Begin replaces
// the first.
const ssoBindCookieName = middleware.SSOBindCookieName

// errSSONotThisBrowser is the fixed sentence the SPA shows when the login was not
// begun in the browser that delivered it.
const errSSONotThisBrowser = "This sign-in was not started in this browser. Start it again from the login page."

// bindingFromRedirect returns the value of query parameter name in the IdP redirect
// core built (state for OIDC, RelayState for SAML), or "" when absent.
func bindingFromRedirect(redirect, name string) string {
	u, err := url.Parse(redirect)
	if err != nil {
		return ""
	}
	return u.Query().Get(name)
}

// setSSOBindCookie binds the login that began with value to this browser, taking
// the shared Secure decision once. crossSitePost is true for the SAML ACS.
func (h *AuthHandler) setSSOBindCookie(w http.ResponseWriter, r *http.Request, value string, crossSitePost bool) {
	secure := middleware.RequestIsHTTPS(r, h.tlsEnabled)
	middleware.SetSSOBindCookie(w, value, crossSitePost, secure)
}

// clearSSOBindCookie removes the binding once the login has ended, whatever the outcome.
func (h *AuthHandler) clearSSOBindCookie(w http.ResponseWriter, r *http.Request, crossSitePost bool) {
	secure := middleware.RequestIsHTTPS(r, h.tlsEnabled)
	middleware.ClearSSOBindCookie(w, crossSitePost, secure)
}

// ssoBrowserBound reports whether this request carries the binding cookie for state.
func ssoBrowserBound(r *http.Request, state string) bool {
	c, err := r.Cookie(ssoBindCookieName)
	if err != nil || c.Value == "" || state == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) == 1
}
