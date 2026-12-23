- **INV-HTTP-federated-login-cookie-only-after-minted-session** On the federated login routes
  (SAML ACS, OIDC callback, WebAuthn login finish, passwordless finish) a session cookie is
  present exactly when the request minted a session (the cookie's SHA-256 is a stored session
  row), only on a 302 redirect without `error=` in its fragment or a 200 success response, with HttpOnly, SameSite=Lax, Path=/
  and Secure when TLS is on. The completion redirect goes to the operator's completion URL with
  a closed fragment key set; a `return_to` it carries is the same-origin path the begin request
  supplied, and the login state stores only such a path. No response echoes a request value or
  the IdP library's error text, and client-controlled input never answers 5xx except 501 for an unconfigured feature. Why: EHAND1,
  handler glue (cookies, redirects, error mapping) had only unit tests. Guard:
  `federated_login_fuzz_test.go` (`FuzzFederatedLoginHandlers`; `TestFederatedLoginControl`
  proves the pristine logins mint and carry return_to; `TestFederatedLoginOraclesRedGreen`
  watches F1/F2/F3/F5/F6 fail on injected defects). Open, not claimed: the WebAuthn login
  handlers still accept trailing data and a body past their 64 KiB cap (HARDENING, Known entries
  in the same file).
