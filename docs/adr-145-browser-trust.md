# ADR-145: What the browser is allowed to trust (as built)

**Status:** Proposed. Part A describes the code on main as built. Part B lists the rules decided on 2026-12-25 and built on 2026-12-31, each with the session that built it. Decided 2026-12-25 (Andrei, FABLE-INFOSEC-WEB-1 decision D-W5 (a)): one ADR for the browser-facing rules.
**Date:** 2026-12-31
**Related:** ADR-028 (credential delivery and setup links), ADR-123, ADR-124 and ADR-130 (web UI, Proposed), `server/middleware/INVARIANTS.md`, `server/http/INVARIANTS.md`, `web/src/INVARIANTS.md`, `docs/operator/csrf-session-binding.md`, `docs/operator/proxy-access-logs.md`.

## Context

The rules the web UI relies on (response headers, cookie flags, CSRF, CORS, token storage, clipboard, return-to and proxy logging) were decided only in invariants and code. FABLE-INFOSEC-WEB-1 (finding F13) found that each of its other findings lacked a written rule to test against. This ADR states each rule once, where it is enforced and which test or invariant proves it. It adds no rule of its own.

"No test found" means no test pins that rule today.

## Decision

### Part A: as built

#### A1. Response headers and CSP

| Rule | Where | Pinned by |
|---|---|---|
| Every response carries the CSP `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none'`. No inline script and no `unsafe-eval` are allowed. | `server/middleware/security_headers.go` | `server/http/security_headers_e2e_test.go:TestSecurityHeaders_RealRouter` |
| The same response also carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, the cross-origin resource, embedder and opener policies, and a `Permissions-Policy`. HSTS is sent only over effective HTTPS. | `server/middleware/security_headers.go` | `server/http/security_headers_e2e_test.go:TestSecurityHeaders_RealRouter`, `server/http/security_headers_e2e_test.go:TestSecurityHeaders_HSTS_GatedByTLSEnabled` |
| The web nginx of the Docker image and of the Helm chart sends the same header set as the Go middleware, at one layer, and no HSTS over plain HTTP. | `web/nginx.conf`; Helm web config | `server/middleware/nginx_conf_security_test.go:TestNginxConfSecurityHeadersMatchGoMiddleware`, `deploy/helm_web_nginx_test.go:TestHelmWebNginxSingleLayerHeadersAndNoPlainHTTPHSTS` |
| No service worker is shipped, so no script can intercept the app's own requests. | web bundle | `server/http/no_service_worker_test.go:TestNoServiceWorkerShipped` |

#### A2. Cookies and token storage

| Rule | Where | Pinned by |
|---|---|---|
| The session cookie `kx_session` is HttpOnly, `Path=/`, `SameSite=Lax`, and Secure whenever the request is effectively HTTPS. Lax, not Strict, so an emailed link and the redirect back from an IdP keep the session. | `SetSessionCookie` in `server/middleware/session_cookie.go`; `INV-MW-secure-cookie-follows-effective-https` | `server/middleware/session_cookie_test.go:TestSetSessionCookie` |
| The CSRF cookie `csrf_token` is readable by the page (not HttpOnly) so the SPA can echo it, with the same Path, SameSite and Secure rule. Its value is not trusted on its own (A3). | `SetCSRFCookie` in `server/middleware/session_cookie.go` | `server/middleware/session_cookie_test.go:TestSetCSRFCookie` |
| The session token is held only in the HttpOnly cookie. The web app never writes it to `localStorage` or `sessionStorage`, including after login, refresh and setup completion. | `web/src/store`; `web/src/INVARIANTS.md` "Auth-token storage — httpOnly cookie only" | `web/src/store/__tests__/sessionTokenNeverPersisted.test.ts` (`INV-WEB-03`, with a planted-token self-check) |
| A federated login sets the session cookie only after a session was actually minted. | `INV-HTTP-federated-login-cookie-only-after-minted-session` | `server/http/handlers/federated_login_fuzz_test.go` (`FuzzFederatedLoginHandlers`, `TestFederatedLoginControl`, `TestFederatedLoginOraclesRedGreen`) |

#### A3. CSRF bound to the session

| Rule | Where | Pinned by |
|---|---|---|
| A cookie-authenticated state-changing request is accepted only when `X-CSRF-Token` is `v1.<key id>.<HMAC-SHA256 of that request's session cookie>` under a key of the ring stored in `system_metadata` (`csrf_hmac_keyring`). A token minted for another session or under another key is refused, even when the `csrf_token` cookie carries the same value. Until the ring loads nothing verifies (fail closed). A bearer-only request needs no CSRF token. No `__Host-` prefix, so plain-HTTP installs keep working. | `server/middleware/csrf.go`, `server/middleware/csrf_keyring.go`, `server/middleware/csrfguard`; `INV-MW-csrf-token-bound-to-session` | `server/middleware/csrf_test.go:TestRequireCSRF_EqualCookieAndHeaderNotBoundRefused`, `server/middleware/csrf_test.go:TestRequireCSRF_TokenOfAnotherSessionRefused`, `server/middleware/csrf_test.go:TestRequireCSRF_TokenUnderAnotherKeyRefused`, `server/middleware/csrf_test.go:TestRequireCSRF_NoKeyringRefuses`, `server/middleware/csrf_test.go:TestRequireCSRF_BearerOnlyRequestPassesThrough`, `server/middleware/csrf_keyring_test.go:TestCSRFProtection_LoadsRingLazilyAndFailsClosed`, `server/middleware/csrf_keyring_test.go:TestRotateCSRFKeyring_OldTokensVerifyNewOnesUseNewKey` |

#### A4. SSO start cookie

| Rule | Where | Pinned by |
|---|---|---|
| An SSO login (OIDC callback, SAML ACS) is accepted only from the browser that began it. Begin sets an HttpOnly binding cookie whose value is the stored state (OIDC `state`, SAML RelayState), valid 10 minutes. The callback refuses a request without a cookie equal to that state before the state is consumed, so a foreign browser can neither get a session nor burn the pending login. | `server/http/handlers/sso_binding.go`; `SetSSOBindCookie` in `server/middleware/session_cookie.go`; `INV-HTTP-sso-login-bound-to-begin-browser` | `server/http/handlers/sso_binding_test.go:TestSSOBinding_OIDC_BeginSetsTheBindingCookie`, `server/http/handlers/sso_binding_test.go:TestSSOBinding_OIDC_ForeignBrowserIsRefusedAndTheStateIsNotBurned`, `server/http/handlers/sso_binding_test.go:TestSSOBinding_SAML_BeginBindsTheRealRelayState`, `server/http/handlers/sso_binding_test.go:TestSSOBinding_SAML_ForeignBrowserIsRefusedBeforeTheStateIsConsumed` |
| Over HTTPS the cookie is `__Host-kx_sso_bind`, so a sibling subdomain cannot plant it; over plain HTTP it is `kx_sso_bind`. A SAML binding over HTTPS is `SameSite=None` for the IdP's cross-site POST; everything else is `SameSite=Lax`, and a SAML start over plain HTTP logs a warning that a strict browser will not send it. | `SSOBindCookieNameFor`, `ssoBindSameSite` in `server/middleware/session_cookie.go` | `server/middleware/sso_bind_cookie_name_test.go:TestSSOBindCookie_HostPrefixExactlyWhenSecure`, `server/http/handlers/sso_binding_test.go:TestSSOBinding_SAML_PlainHTTPFallsBackToLax`, `server/http/handlers/sso_binding_test.go:TestSSOBinding_SAML_SecureFollowsTrustedProxy`, `server/http/handlers/sso_binding_host_prefix_test.go` |

#### A5. CORS

| Rule | Where | Pinned by |
|---|---|---|
| CORS allows credentials only for listed origins: in the `development` environment the local dev origins, otherwise `server.http.allowed_origins`, or `https://<domain>` when none is set. The `X-CSRF-Token` header is allowed. | `server/http/router.go` (CORS middleware, `getAllowedOrigins`) | `server/http/environment_cors_test.go:TestEnvironmentLabel_TemplatesDoNotRelaxCORS` |
| A wildcard or a malformed entry in `allowed_origins` is refused at config validation. | `validateAllowedOrigins` in `internal/config/config_server.go` | `internal/config/config_load_test.go:TestValidate_RejectsWildcardAllowedOrigin`, `internal/config/config_load_test.go:TestValidate_RejectsMalformedAllowedOrigin`, `internal/config/cors_allowed_origins_findings_test.go:TestValidateAllowedOrigins_RejectsWildcardInsideEntry` |

#### A6. Return-to

| Rule | Where | Pinned by |
|---|---|---|
| A return-to target is used only if it is a same-origin path: one leading `/`, no `//`, no backslash, no scheme and no host after parsing. Anything else is dropped (the server stores an empty return-to; the client falls back to its default page). | `SanitizeReturnTo` in `internal/core/rules/return_to.go` (server, used by SSO); `isSafeReturnTo` in `web/src/utils/routing.ts` (client, also refuses control characters) | `internal/core/rules/return_to_review_test.go:TestSanitizeReturnTo_OpenRedirectShapes`, `internal/core/rules/sso_returnto_redirect_fuzz_test.go:FuzzReturnToOpenRedirectDifferential`, `internal/core/sso_test.go:TestSanitizeReturnTo`, `server/http/handlers/federated_login_fuzz_test.go:TestFedSafeReturnToBoundaries`, `web/src/utils/__tests__/routing.test.ts` (`describe('isSafeReturnTo')`) |

#### A7. Clipboard

| Rule | Where | Pinned by |
|---|---|---|
| A copied secret is cleared from the clipboard after a timeout (`VITE_CLIPBOARD_CLEAR_TIMEOUT`, default 30 seconds), unless a successful read shows the user copied something else since. If the clipboard cannot be read, it is cleared anyway. If the clear itself is refused, a visible notice says the value may still be on the clipboard. | `copyToClipboard` in `web/src/utils/index.ts` | `web/src/utils/__tests__/utils.test.ts` (`describe('copyToClipboard')`: clears after the timeout, does not clear a changed clipboard, clears when the read is denied, shows the notice when the clear is refused) |

#### A8. Logs

| Rule | Where | Pinned by |
|---|---|---|
| The web nginx (Docker image and Helm chart) writes a masked access-log line: a setup token in the path becomes `/auth/setup/[MASKED]`, and the query of any `/auth/sso/` or `/auth/saml/` URL, or of any URL with a `code`, `state` or `*token` parameter, becomes `?[MASKED]`, in the request and in the Referer. The Helm chart switches the ingress controller's own access log off for the Ingress by default (`ingress.controllerAccessLog=false`), because its format is controller-wide and logs the full URI. | `web/nginx.conf`; Helm `keyorix.web.logMasking`; `docs/operator/proxy-access-logs.md` | `deploy/nginx_access_log_mask_test.go:TestWebNginxConfAccessLogMasked`, `deploy/nginx_access_log_mask_test.go:TestHelmWebNginxAccessLogMasked`, `deploy/nginx_access_log_mask_test.go:TestHelmIngressControllerAccessLogAnnotation`, `deploy/nginx_access_log_mask_test.go:TestAccessLogMaskChecker_CatchesWeakConfigs`, `deploy/nginx_access_log_mask_behaviour_test.go:TestWebNginxAccessLogMasked_RealNginx` (a real nginx in Docker; skips when Docker or the base image is unavailable) |
| The server's own access log never holds a query value unless the key is allowlisted and the value has that key's shape; setup tokens and SSO callback queries are redacted. | `server/middleware/logger.go`; `INV-MW-access-log-query-redact-by-default` | `server/middleware/logger_test.go:TestLogger_RedactsSetupToken`, `server/middleware/logger_test.go:TestLogger_RedactsSSOCallbackQuery`, and the guards named in the invariant |
| What an operator's own reverse proxy logs is outside the code. | `docs/operator/proxy-access-logs.md` | not testable here |

### Part B: decided 2026-12-25, built 2026-12-31

Decided 2026-12-25 as FABLE-INFOSEC-WEB-1 D-W2 (a). Built 2026-12-31 by **INFOSEC-WEB-SSO-PAGES-2** (ADR-028, amendment 2026-12-31); each rule below describes the code on main:

- The setup page moves to `/setup` and the token moves to the URL fragment (`<base_url>/setup#<token>`), which a browser never sends, so no server or proxy log and no Referer sees it. The page reads the token's description through `POST /auth/setup/describe`. The link is built in `internal/core/setup_delivery.go` and the route is `/setup` in `web/src/App.tsx`. Links sent before the change were `<base_url>/auth/setup/<token>`; A8 masks those.
- The SSO completion page is `/sso/complete` (`server/wire_sso.go`, `web/src/App.tsx`); it used to be `/auth/sso/complete`.
- The old `/auth/` page URLs answer the API's JSON 404 (`isBackendRoute` in `server/http/router.go` covers the `/auth/` prefix), so a page URL is never served by the API router as HTML.
- The setup-token lookup, `POST /auth/setup/describe`, has a per-address failure limit (FABLE-INFOSEC-WEB-1 F14: `setupLookupFailureBurst` and `setupLookupFailureRefill` in `server/http/failure_budgets.go`, applied in `server/http/router.go`). The old `GET /auth/setup/{token}` route no longer exists.

A8's setup-token row remains for links sent before the change, and ADR-028 carries the amendment.

## Rejected alternatives

- Leaving the rules in invariants only (D-W5 (b)): rejected, because each WEB-1 finding lacked a decided rule to test against.
- Keeping the plain double-submit CSRF cookie with a `__Host-` prefix under TLS (D-W4 (b)): rejected, it breaks plain-HTTP installs and does not bind the token to a session.
- Documenting proxy logs as sensitive instead of masking them (D-W3 (b)): rejected for masking with a test.

## Consequences

- A change to any header, cookie flag, CORS rule or return-to rule has a named test that fails; the nginx and Helm headers cannot drift from the Go middleware unnoticed.
- A party able to set cookies for the host (a sibling subdomain, a plain-HTTP hop) is still not stopped by the CSRF token or, over plain HTTP, by the SSO binding; serving over TLS is what closes it.
- SAML sign-in over plain HTTP fails in strict browsers.
- Setup links sent before Part B landed carry the token in the request path and are protected by masking, not by construction, until they expire; current links keep it in the fragment.

## Open decisions

None raised here.
