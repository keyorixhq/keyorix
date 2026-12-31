// sso.go — human SSO login endpoints (OIDC authorization-code flow). All three are
// unauthenticated (mounted outside the session middleware): the login redirect, the
// IdP callback, and the provider list the login page reads. On success the callback
// hands the SPA its session in the HttpOnly session cookie and redirects to the web
// completion page; the URL fragment carries only expiry times, return_to or an error,
// never the token.
package handlers

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/core"
)

// oauthErrorAllowlist is the fixed set of error codes defined by RFC 6749 §4.1.2.1 and
// RFC 6749 §5.2, plus common OIDC extensions. Any error code NOT in this list is
// replaced with a generic message to prevent injection via a crafted callback URL.
var oauthErrorAllowlist = map[string]bool{
	"access_denied":              true,
	"invalid_request":            true,
	"unauthorized_client":        true,
	"unsupported_response_type":  true,
	"invalid_scope":              true,
	"server_error":               true,
	"temporarily_unavailable":    true,
	"interaction_required":       true,
	"login_required":             true,
	"account_selection_required": true,
	"consent_required":           true,
}

// sanitiseSSOError returns the IdP-supplied error code if it is a known OAuth 2.0 / OIDC
// code, or a generic "SSO login failed" string otherwise, preventing untrusted input from
// being reflected into the SPA fragment.
func sanitiseSSOError(code string) string {
	if oauthErrorAllowlist[code] {
		return code
	}
	return "SSO login failed"
}

// msgEmailDomainNotAllowed is core's WHOLE domain-allowlist refusal (internal/core
// sso.go and scim.go); a handler reflects it only on an exact match.
const msgEmailDomainNotAllowed = "email domain is not on the allowlist"

// safeSSOErrors is the small set of deliberately-crafted, safe messages core's SSO
// and SAML paths return WITHOUT wrapping a lower-layer error. Each entry is the whole
// Error() text: an authorization-code exchange failure, an id_token verification
// failure, a SAML library rejection or a storage-layer lookup error wraps or carries a
// raw error and can hold internal detail (a library's wording, an upstream IdP
// response fragment, DB/ORM text), and that text can CONTAIN one of these phrases (an
// IdP error_description saying "login state expired"). Reflecting it into the redirect
// fragment the browser receives would leak it to the client (backlog #116,
// HANDLER-ERRTEXT-MATCH-1), so only an exact match is safe.
var safeSSOErrors = map[string]bool{
	errUnknownSSOProvider:                                         true,
	"unknown SAML provider":                                       true,
	"invalid or expired login state":                              true,
	"login state does not match the callback provider":            true,
	"login state expired":                                         true,
	"the token response carried no id_token":                      true,
	"the assertion carried no subject or email":                   true,
	"no Keyorix account matches this SSO identity":                true,
	"the IdP returned no email; cannot auto-provision an account": true,
	msgEmailDomainNotAllowed:                                      true,
	// #2903: a login refused because the IdP's group/role assertion could not be
	// fully applied. core returns these as the WHOLE Error() of its refusal
	// (ssoLoginRefusedError), with the storage cause kept only in the Unwrap chain.
	core.SSOMsgGroupReconcileRefused:   true,
	core.SSOMsgRoleReconcileRefused:    true,
	core.SSOMsgLastAdminRemovalRefused: true,
}

// isSafeSSOError reports whether msg is exactly one of safeSSOErrors. A message that
// merely contains one of them (a wrapped upstream error) is not safe.
func isSafeSSOError(msg string) bool {
	return safeSSOErrors[msg]
}

// ListSSOProviders handles GET /auth/sso/providers — the enabled provider names, so
// the login page can render the right "Sign in with …" buttons.
func (h *AuthHandler) ListSSOProviders(w http.ResponseWriter, _ *http.Request) {
	sendSuccess(w, map[string]any{"providers": h.coreService.SSOProviderNames()}, "")
}

// BeginSSO handles GET /auth/sso/{provider}/login — redirects the browser to the IdP
// authorization endpoint with a fresh state + nonce.
func (h *AuthHandler) BeginSSO(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if h.coreService.IsSSOBeginRateLimited(r.Context(), ip) {
		sendError(w, "TooManyRequests", "Too many login attempts. Try again later.", http.StatusTooManyRequests, nil)
		return
	}
	// AUTH-BUDGET-EXACT-1 (F1): the count is the check (see AdmitSSOBeginAttempt).
	if !h.coreService.AdmitSSOBeginAttempt(r.Context(), ip) {
		sendError(w, "TooManyRequests", "Too many login attempts. Try again later.", http.StatusTooManyRequests, nil)
		return
	}

	provider := chi.URLParam(r, "provider")
	authURL, err := h.coreService.BeginSSO(r.Context(), provider, r.URL.Query().Get("return_to"))
	if err != nil {
		msg := err.Error()
		if msg != errUnknownSSOProvider {
			log.Printf("Error beginning SSO login via provider %q: %v", provider, err)
			msg = clientSafe(err)
		}
		sendError(w, "SSOError", msg, http.StatusBadRequest, nil)
		return
	}
	// Bind the login to this browser (login CSRF, sso_binding.go). No state in the
	// URL means there is nothing to bind: refuse rather than start an unbound login.
	bind := bindingFromRedirect(authURL, "state")
	if bind == "" {
		log.Printf("Error beginning SSO login via provider %q: authorization URL carries no state", provider)
		sendError(w, "SSOError", "Could not start the sign-in.", http.StatusInternalServerError, nil)
		return
	}
	h.setSSOBindCookie(w, r, bind, false)
	// authURL is built by core from the provider's operator-configured, discovery-
	// resolved OIDC authorization endpoint (plus our state/nonce) — never user input.
	http.Redirect(w, r, authURL, http.StatusFound) // #nosec G710 -- operator-configured IdP endpoint, not user-controlled
}

// CompleteSSO handles GET /auth/sso/{provider}/callback — exchanges the code, mints a
// session, sets it as a cookie, and redirects to the SPA completion page (the token is
// not in the fragment).
func (h *AuthHandler) CompleteSSO(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	completeURL, ok := h.coreService.SSOCompleteURL(provider)
	if !ok {
		sendError(w, "SSOError", errUnknownSSOProvider, http.StatusBadRequest, nil)
		return
	}

	q := r.URL.Query()
	if errParam := q.Get("error"); errParam != "" {
		// Validate against the OAuth 2.0 error code allowlist before reflecting
		// into the fragment — the raw IdP parameter is untrusted input.
		h.redirectFragment(w, r, completeURL, url.Values{"error": {sanitiseSSOError(errParam)}})
		return
	}
	code, state := q.Get("code"), q.Get("state")
	if code == "" || state == "" {
		h.redirectFragment(w, r, completeURL, url.Values{"error": {"missing code or state"}})
		return
	}

	// The login must come back to the browser that began it (sso_binding.go). Checked
	// before core consumes the state, so a stranger's request cannot burn it.
	if !h.ssoBrowserBound(r, state) {
		h.redirectFragment(w, r, completeURL, url.Values{"error": {errSSONotThisBrowser}})
		return
	}
	h.clearSSOBindCookie(w, r, false)

	session, _, returnTo, err := h.coreService.CompleteSSO(r.Context(), provider, code, state, r.Header.Get("User-Agent"), clientIP(r))
	if err != nil {
		msg := err.Error()
		if errors.Is(err, core.ErrMutationAuditUnavailable) {
			// #4718: the login's audit row was refused, so core rolled the session
			// (and a JIT account) back. A redirect has no status, so the fragment
			// carries the refusal's fixed sentence, never the wrapped cause.
			log.Printf("SSO login via provider %q refused, audit log unavailable: %v", provider, err)
			msg = core.MutationAuditUnavailableMessage
		} else if scopeMsg, ok := ssoRoleScopeErrorMessage(err); ok {
			log.Printf("SSO login via provider %q refused by the role-scope check: %v", provider, err)
			msg = scopeMsg
		} else if !isSafeSSOError(msg) {
			log.Printf("Error completing SSO login via provider %q: %v", provider, err)
			msg = clientSafe(err)
		}
		h.redirectFragment(w, r, completeURL, url.Values{"error": {msg}})
		return
	}

	// Cookies survive a redirect fine — the browser stores them from this 302
	// response before following Location. The session is delivered exclusively
	// via the HttpOnly/Secure cookie; the token is NOT included in the fragment
	// (#r125-H3: a fragment token is exposed to JS, browser history, and
	// extensions — the cookie is the correct and sufficient delivery mechanism).
	h.setSessionCookies(w, r, session)

	frag := url.Values{}
	if session.ExpiresAt != nil {
		frag.Set("expires_at", session.ExpiresAt.Format(time.RFC3339))
	}
	if session.AbsoluteExpiresAt != nil {
		frag.Set("absolute_expires_at", session.AbsoluteExpiresAt.Format(time.RFC3339))
	}
	if returnTo != "" {
		frag.Set("return_to", returnTo)
	}
	h.redirectFragment(w, r, completeURL, frag)
}

// redirectFragment 302-redirects to base#<encoded values>, delivering non-secret data
// (expiry times, return_to, or an error) to the SPA without it touching query logs. The
// session token is never put here; it travels in the cookie. base is the provider's
// operator-configured completion URL (SSOCompleteURL); the fragment carries data.
func (h *AuthHandler) redirectFragment(w http.ResponseWriter, r *http.Request, base string, values url.Values) {
	// base is operator-configured (the SSO completion URL derived from redirect_url),
	// not user input; the fragment is data the SPA reads.
	http.Redirect(w, r, base+"#"+values.Encode(), http.StatusFound) // #nosec G710 -- operator-configured completion URL, not user-controlled
}
