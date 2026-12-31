package middleware

import (
	"crypto/rand"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
)

// SessionCookieName and CSRFCookieName are the two cookies issued alongside a
// session: the session cookie carries the opaque session token and is HttpOnly
// (never JS-readable, closing the XSS-blast-radius gap the localStorage-token
// design had); the CSRF cookie is deliberately readable by JS so it can be
// echoed back as CSRFHeaderName on state-changing requests; its value is bound
// to the session — see CSRFProtection in csrf.go.
const (
	SessionCookieName = csrfguard.SessionCookieName
	CSRFCookieName    = csrfguard.CSRFCookieName
	CSRFHeaderName    = csrfguard.CSRFHeaderName

	// AdminSessionCookieName stashes an admin's own session token, plaintext,
	// while they're impersonating another user — set alongside the swap to the
	// impersonation session's SessionCookieName, cleared when impersonation ends.
	// This is how "return to admin" is restored under hashed-at-rest session
	// storage: the server never retains a plaintext token after issuing it (see
	// local_auth.go's hashSessionToken), so it can't recall the admin's original
	// token from the database once impersonation has started — only the browser,
	// which received it live, still has it. Round-tripping it through a second
	// HttpOnly cookie (never JS-readable, so this doesn't reopen the exposure the
	// cookie migration closed) lets End validate-and-restore it without the
	// server ever needing to store or recover a plaintext value itself.
	AdminSessionCookieName = "kx_admin_session"
)

// SetSessionCookie issues (or rotates) the HttpOnly session cookie. SameSite=Lax,
// not Strict: Strict drops the cookie on a top-level cross-site navigation into
// the app (a bookmarked link, an emailed deep link, the redirect back from an
// OIDC/SAML IdP), forcing a spurious re-login even with a live session — Lax
// already blocks the cross-site POST case CSRF actually depends on. expiresAt
// nil means no absolute ceiling for this session (matches the existing
// AbsoluteExpiresAt semantics) — the cookie is then a browser-session cookie
// with no Expires/Max-Age, cleared when the browser closes.
func SetSessionCookie(w http.ResponseWriter, token string, expiresAt *time.Time, secure bool) {
	cookie := &http.Cookie{ // #nosec G124 -- Secure is threaded from cfg.Server.HTTP.TLS.Enabled; hardcoding true would break local HTTP dev
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
	if expiresAt != nil {
		cookie.Expires = *expiresAt
	}
	http.SetCookie(w, cookie) // NOSONAR -- Secure flag comes from runtime TLS config
}

// ClearSessionCookie expires the session cookie immediately (logout, or the
// gone-original-session case when ending impersonation).
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- NOSONAR go:S2092 false positive: Secure is threaded from runtime TLS config
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// SetCSRFCookie issues (or rotates) the CSRF double-submit cookie. Not HttpOnly
// — the SPA reads it and echoes it back as CSRFHeaderName; the security
// property comes from a cross-site attacker being unable to read or set a
// custom header on a request to this origin (no third-party origin is
// allowlisted by this app's CORS config), not from the cookie being secret.
func SetCSRFCookie(w http.ResponseWriter, token string, secure bool) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- NOSONAR go:S2092 go:S3330 false positive: HttpOnly:false intentional for CSRF double-submit; Secure from runtime TLS
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCSRFCookie expires the CSRF cookie (logout).
func ClearCSRFCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- NOSONAR go:S2092 go:S3330 false positive: HttpOnly:false intentional for CSRF double-submit; Secure from runtime TLS
		Name:     CSRFCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// SetAdminSessionCookie stashes the admin's own session token while they
// impersonate another user. expiresAt should match the impersonation session's
// own expiry, so the stash cookie never outlives the impersonation window it
// belongs to (see AdminSessionCookieName's doc comment for why this exists).
func SetAdminSessionCookie(w http.ResponseWriter, token string, expiresAt *time.Time, secure bool) {
	cookie := &http.Cookie{ // #nosec G124 -- Secure is threaded from cfg.Server.HTTP.TLS.Enabled; hardcoding true would break local HTTP dev
		Name:     AdminSessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
	if expiresAt != nil {
		cookie.Expires = *expiresAt
	}
	http.SetCookie(w, cookie) // NOSONAR -- Secure flag comes from runtime TLS config; go:S2092 false positive
}

// ClearAdminSessionCookie removes the stashed admin session cookie once
// impersonation ends (restored or not).
func ClearAdminSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- NOSONAR go:S2092 false positive: Secure is threaded from runtime TLS config
		Name:     AdminSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// SSOBindCookieName carries the browser binding of an SSO / SAML login in flight:
// its value is the stored login state, set at Begin and required at the callback /
// ACS (login CSRF, see handlers/sso_binding.go). It is the plain-HTTP name; over
// HTTPS the cookie is ssoBindHostCookieName. Setter and readers take the name from
// SSOBindCookieNameFor, never from either constant.
const SSOBindCookieName = "kx_sso_bind"

// ssoBindHostCookieName is the HTTPS name. A browser accepts a "__Host-" cookie only
// when it is Secure, has Path=/ and no Domain, so a sibling subdomain (which can set
// a Domain cookie named kx_sso_bind for this host) cannot plant it. Browsers reject
// the prefix on a non-Secure cookie, so plain HTTP keeps SSOBindCookieName.
const ssoBindHostCookieName = "__Host-" + SSOBindCookieName

// SSOBindCookieNameFor returns the binding cookie's name for a request whose shared
// Secure decision (RequestIsHTTPS) is secure. Begin and the callback / ACS of one
// login see the same decision, so they agree on the name.
func SSOBindCookieNameFor(secure bool) string {
	if secure {
		return ssoBindHostCookieName
	}
	return SSOBindCookieName
}

// ssoBindMaxAge matches the lifetime of the stored state (core ssoStateTTL, 10 min).
const ssoBindMaxAge = 10 * time.Minute

// SetSSOBindCookie binds a login that began with value to this browser. A SAML ACS
// is a cross-site POST from the IdP, which a SameSite=Lax cookie does not accompany,
// so with crossSitePost the cookie is SameSite=None, but only when secure (browsers
// drop None without Secure); the OIDC callback is a top-level GET, which Lax covers.
// A SAML cookie that falls back to Lax logs a rate-limited operator warning.
func SetSSOBindCookie(w http.ResponseWriter, value string, crossSitePost, secure bool) {
	if crossSitePost && !secure {
		warnSSOBindLaxFallback()
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure is threaded from the request's TLS decision; hardcoding true would break local HTTP dev
		Name:     SSOBindCookieNameFor(secure),
		Value:    value,
		Path:     "/",
		MaxAge:   int(ssoBindMaxAge / time.Second),
		HttpOnly: true,
		Secure:   secure,
		SameSite: ssoBindSameSite(crossSitePost, secure),
	})
}

// ClearSSOBindCookie removes the binding once the login has ended, whatever the
// outcome. The attributes match SetSSOBindCookie so the browser replaces the cookie.
func ClearSSOBindCookie(w http.ResponseWriter, crossSitePost, secure bool) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure is threaded from the request's TLS decision
		Name:     SSOBindCookieNameFor(secure),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: ssoBindSameSite(crossSitePost, secure),
	})
}

// ssoBindLaxWarnEvery bounds the Lax-fallback warning: one line per interval, not
// one per sign-in attempt.
const ssoBindLaxWarnEvery = time.Minute

// ssoBindLaxWarnedAt is the UnixNano time of the last Lax-fallback warning (0: none yet).
var ssoBindLaxWarnedAt atomic.Int64

// warnSSOBindLaxFallback tells the operator why SAML sign-in is about to fail: the
// binding cookie of a SAML login fell back to SameSite=Lax, which the IdP's
// cross-site POST to the ACS does not carry, so the ACS refuses the sign-in. It
// names only the causes and the setting, never the cookie or the request.
func warnSSOBindLaxFallback() {
	now := time.Now().UnixNano()
	last := ssoBindLaxWarnedAt.Load()
	if last != 0 && now-last < int64(ssoBindLaxWarnEvery) {
		return
	}
	if !ssoBindLaxWarnedAt.CompareAndSwap(last, now) {
		return // another request logged it
	}
	log.Printf("WARNING: SAML sign-in started on a request that is not HTTPS, so its browser-binding cookie is SameSite=Lax " +
		"(browsers drop SameSite=None without Secure); the IdP's cross-site POST to the ACS arrives without it and the sign-in " +
		"is refused. Cause: the server is served over plain HTTP, or a TLS-terminating proxy in front of it is not listed in " +
		"server.http.trusted_proxies (its X-Forwarded-Proto: https is then ignored). Serve over TLS or list the proxy. " +
		"(logged at most once a minute)")
}

func ssoBindSameSite(crossSitePost, secure bool) http.SameSite {
	if crossSitePost && secure {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

// GenerateCSRFToken creates a cryptographically random 32-byte hex token, mirroring
// internal/core's unexported generateSecureToken (duplicated rather than exported
// solely for this — it's a two-line primitive, not shared state).
func GenerateCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}

// dropSetCookies removes every Set-Cookie line for name already queued on h
// (CSRFProtection.IssueCookie replaces a handler's csrf_token cookie with the
// session-bound one). It only deletes lines a cookie helper wrote; it never
// builds a cookie, so every cookie still takes the shared Secure decision.
func dropSetCookies(h http.Header, name string) {
	const key = "Set-Cookie"
	var kept []string
	for _, line := range h.Values(key) {
		if c, err := http.ParseSetCookie(line); err == nil && c.Name == name {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		h.Del(key)
		return
	}
	h[key] = kept
}
