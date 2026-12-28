package csrfguard

import (
	"crypto/subtle"
	"net/http"
)

// SessionCookieName, CSRFCookieName and CSRFHeaderName are the names the
// double-submit rule reads. server/middleware re-exports them.
const (
	SessionCookieName = "kx_session"
	CSRFCookieName    = "csrf_token"
	CSRFHeaderName    = "X-CSRF-Token"
)

// csrfProtectedMethods are the state-changing methods that require a matching
// X-CSRF-Token header once cookie-based auth is in play. GET/HEAD/OPTIONS never
// mutate state, so they're exempt (and must stay exempt — CSRF-protecting a safe
// method would just break normal navigation/prefetch with no security benefit).
var csrfProtectedMethods = map[string]bool{
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

// Check applies the double-submit cookie pattern to r and returns "" when the
// request may proceed, or the refusal message the caller answers with 403. This is
// only meaningful — and only checked — for requests carrying the session cookie:
// a pure-Bearer caller (PAT, machine token, CI/API client) is immune to CSRF by
// construction, since a browser can't be tricked into sending a custom header
// cross-site without this app's CORS config allowlisting the attacker's origin (it
// allowlists none). Requiring the header only for cookie-authenticated requests
// also means the header/cookie value comparison never runs, and a missing CSRF
// cookie never wrongly rejects, a plain Bearer request.
func Check(r *http.Request) string {
	if !csrfProtectedMethods[r.Method] {
		return ""
	}

	sessionCookie, err := r.Cookie(SessionCookieName)
	if err != nil || sessionCookie.Value == "" {
		// No session cookie on this request — Bearer-only caller, not subject to CSRF.
		return ""
	}

	csrfCookie, err := r.Cookie(CSRFCookieName)
	if err != nil || csrfCookie.Value == "" {
		return "Missing CSRF token"
	}

	headerValue := r.Header.Get(CSRFHeaderName)
	if headerValue == "" {
		return "Missing CSRF token header"
	}

	if subtle.ConstantTimeCompare([]byte(headerValue), []byte(csrfCookie.Value)) != 1 {
		return "CSRF token mismatch"
	}

	return ""
}
