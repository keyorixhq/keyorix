# Threat Model: Web UI

> Part of [`docs/security/threat-models/`](README.md). Derived from
> [`../threat-model.md`](../threat-model.md) §4 (boundary B5) and
> [`../architecture.md`](../architecture.md) §6. This is the one
> component the system-wide threat model's own positioning note flags as
> narrower in scope than the rest: "the rest of the frontend beyond CSP
> and token storage is explicitly out of scope for the 2026-09 review
> and scheduled as its own future pass." That caveat is repeated here
> rather than silently dropped.

## 1. System context

```mermaid
flowchart TB
    BROWSER["Browser\n(React SPA, served from the\nsame single binary as the API)"]
    COOKIE["kx_session cookie\n(HttpOnly, Secure, SameSite=Lax —\nNEVER readable by JS, NEVER\nin localStorage)"]
    CSRFCOOKIE["csrf_token cookie\n(JS-readable, double-submit —\ncarries no authority alone)"]
    ZUSTAND["zustand persist →\nlocalStorage\n(profile, expiry bookkeeping ONLY —\nno credential material)"]
    CSP["CSP header:\ndefault-src 'self'; script-src 'self';\nstyle-src 'self' 'unsafe-inline'; ...\nframe-ancestors 'none'; object-src 'none'"]
    API["Server API\n(server-api.md)"]

    BROWSER -->|every request| COOKIE
    BROWSER -->|state-changing requests| CSRFCOOKIE
    BROWSER <-->|non-credential UX state| ZUSTAND
    CSP -. served on every\nresponse .-> BROWSER
    COOKIE --> API
    CSRFCOOKIE -->|CSRFProtection.Require middleware| API
```

## 2. Trust boundaries

| Boundary (from `../threat-model.md` §3) | What crosses it | Enforcement |
|---|---|---|
| B5 — Web UI ↔ server | Session cookie (`kx_session`) + session-bound CSRF token | `server/middleware/session_cookie.go`; `CSRFProtection`/`csrf.go`, `csrfguard/`, `csrf_keyring.go` |

## 3. Threat table

| ID | STRIDE | Description | Mitigation | Evidence link | Residual risk / GAP |
|---|---|---|---|---|---|
| WEB-1 | Spoofing (session theft via XSS) | An XSS vulnerability lets a script read the session token and exfiltrate it. | The session token is delivered exclusively via an `HttpOnly`, `Secure`, `SameSite=Lax` cookie — never readable by JS, never in `localStorage`. A deliberate migration away from an earlier `localStorage`-token design. | 2026-09 security review, frontend session-token-storage check | The accepted CSP `style-src unsafe-inline` finding (`#1273`/`#1302`) — investigated and accepted as a documented tradeoff (Tailwind/CSS-in-JS runtime style injection needs it), not a regression. `script-src` carries **no** such exception (`server/middleware/security_headers_test.go` asserts this directly). |
| WEB-2 | CSRF | A cross-site request forges a state-changing action using the victim's authenticated session. | A session-bound token (`v1.<key id>.<HMAC-SHA256 of the session cookie under a server key>`) that the web client echoes as `X-CSRF-Token`; the server recomputes it for the request's own session, so a party that can plant cookies for the host name cannot choose a passing value (INFOSEC-WEB-CSRF-1). | `CSRFProtection`/`csrf.go`, `server/middleware/csrfguard/`, `csrf_keyring.go`; `TestCSRF_TokenFromAnotherSessionRefused` | The pre-session sign-in routes carry no CSRF token (login CSRF), see `docs/operator/csrf-session-binding.md`. |
| WEB-3 | Tampering with client-side state | Manipulated `localStorage` content is loaded and trusted before the server validates the session. | `zustand`'s `persist` middleware writes only non-credential bookkeeping (profile fields, expiry timestamps) to `localStorage` — verified by reading `web/src/store/authStore.ts` directly. `skipHydration` prevents the persist middleware from loading stale values synchronously *before* server-side session validation. | `web/src/store/authStore.ts` | None identified for this specific mechanism. |
| WEB-4 | Information disclosure (clickjacking/framing) | The page is framed by a malicious site, or loads legacy plugin content as an attack vector. | `frame-ancestors 'none'` and `object-src 'none'` in the CSP header. | `server/middleware/security_headers.go` | None identified. |
| WEB-5 | Information disclosure (impersonation session handoff) | Ending an impersonation session leaves the client holding two valid session tokens, or fails to restore the admin's original session correctly. | Session restore/clear on impersonation-end is handled **server-side** as part of the response, not by client-side token juggling. | `authStore.ts` comments | None identified. |

### WEB-2 boundary: routes used before a session exists (login CSRF)

Read from `server/http/router.go` and the handlers; the session-bound token covers only requests that already carry a session cookie.

- **Checked:** every `/api/v1` change and `POST /auth/logout` (`csrf.Require`).
- **Exempt, authorised by something that is not a session cookie:** `POST /auth/login` (password), `/auth/password-reset` (takes an email address, sends the reset link to that mailbox only; throttled per email and per IP, and an attacker can send the same request directly), `/auth/mfa/verify` and the WebAuthn login and passwordless steps (single-use challenge), `/auth/setup/consume` (single-use setup token), `/system/init` (bootstrap token, failure budget). A forged cross-site request to these carries no credential the attacker lacks.
- **Exempt, authorised by a single-use `state`/`InResponseTo` the server stores:** `GET /auth/sso/{provider}/callback` and `POST /auth/saml/{provider}/acs`. That value is not bound to the browser that began the login (no cookie is set at Begin), so it does not stop login CSRF: a victim's browser made to deliver an attacker's own code and state ends up signed in as the attacker (`docs/fuzzing/sso-flow-state-coverage.md`, candidate A). Open on this page's revision; a separate change binds the state to the starting browser with a short-lived cookie.
- **Exempt although it reads the session cookie:** `POST /auth/refresh` (the handler takes the cookie before the `Authorization` header). It rotates the caller's own session and its response is not readable cross-origin; a forged request needs the cookie, which `SameSite=Lax` withholds from other sites, so only a same-site sibling origin can send it. The effect is a forced rotation, not a takeover.
- The residual stays as stated in WEB-2: no pre-session CSRF token exists; the login routes above are not covered by the session binding.

## 4. Residual risks, stated honestly

- **This document inherits the same scope caveat as the system-wide
  threat model.** Beyond CSP headers and token-storage location — the
  two areas the 2026-09 security review actually examined — the rest of
  the frontend (component-level XSS sinks, third-party JS dependency
  risk, build-pipeline supply chain for `web/`) has not been through a
  dedicated review pass as of this writing. This is stated as an open
  scope gap, not claimed as covered.
