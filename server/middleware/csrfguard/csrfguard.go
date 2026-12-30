package csrfguard

import (
	"net/http"
)

// SessionCookieName, CSRFCookieName and CSRFHeaderName are the names the
// CSRF rule reads and the cookie the token is issued under. server/middleware
// re-exports them.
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

// Protected reports whether method is one the CSRF rule applies to.
func Protected(method string) bool { return csrfProtectedMethods[method] }

// Check applies the session-bound CSRF rule to r and returns "" when the request
// may proceed, or the refusal message the caller answers with 403. A
// state-changing request that carries the session cookie passes only when its
// X-CSRF-Token header is the token ring binds to that session cookie's value
// (Keyring.Verify); the csrf_token cookie is not consulted, it is only how the
// browser learns the token. A nil ring (not loaded yet) verifies nothing, so
// every such request is refused (fail closed).
//
// This is only meaningful — and only checked — for requests carrying the session
// cookie: a pure-Bearer caller (PAT, machine token, CI/API client) is immune to
// CSRF by construction, since a browser can't be tricked into sending a custom
// header cross-site without this app's CORS config allowlisting the attacker's
// origin (it allowlists none). Requiring the header only for cookie-authenticated
// requests also means the token check never runs, and a missing key ring never
// wrongly rejects, a plain Bearer request.
func Check(r *http.Request, ring *Keyring) string {
	if !csrfProtectedMethods[r.Method] {
		return ""
	}

	sessionCookie, err := r.Cookie(SessionCookieName)
	if err != nil || sessionCookie.Value == "" {
		// No session cookie on this request — Bearer-only caller, not subject to CSRF.
		return ""
	}

	headerValue := r.Header.Get(CSRFHeaderName)
	if headerValue == "" {
		return "Missing CSRF token header"
	}

	if ring == nil {
		// No key ring: nothing can verify, so nothing passes.
		return "CSRF token mismatch"
	}
	if ok, _ := ring.Verify(sessionCookie.Value, headerValue); !ok {
		return "CSRF token mismatch"
	}

	return ""
}
