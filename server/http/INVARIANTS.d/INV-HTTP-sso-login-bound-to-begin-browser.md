- **INV-HTTP-sso-login-bound-to-begin-browser** An SSO login (OIDC callback, SAML ACS) is accepted only
  from the browser that began it. `BeginSSO` / `BeginSAML` set the HttpOnly `kx_sso_bind` cookie whose
  value is the stored state (OIDC `state`, SAML RelayState); `CompleteSSO` / `CompleteSAML` refuse a
  request without a cookie equal to that state, with a fixed message, BEFORE core consumes the state,
  so a foreign browser can neither obtain a session nor burn the pending login. Otherwise an attacker
  who begins a login and signs in at the IdP as themself can make a victim's browser deliver that code
  and state, and the victim's browser then holds a session for the attacker's account (login CSRF). Why:
  CSRF-TAILS-3 (`docs/fuzzing/sso-flow-state-coverage.md` candidate A). Guard:
  `TestSSOBinding_OIDC_ForeignBrowserIsRefusedAndTheStateIsNotBurned`,
  `TestSSOBinding_SAML_ForeignBrowserIsRefusedBeforeTheStateIsConsumed`,
  `TestSSOBinding_OIDC_BeginSetsTheBindingCookie`, `TestSSOBinding_SAML_BeginBindsTheRealRelayState`
  (they drive the real Begin and use the cookie it sets). Not covered: a party able to set cookies for
  the host (a sibling subdomain, a plain-HTTP hop) can plant its own state in the victim's browser, as
  with the session-bound CSRF token; SAML over plain HTTP, where the cookie is SameSite=Lax and a
  strict browser does not send it with the IdP's cross-site POST.
