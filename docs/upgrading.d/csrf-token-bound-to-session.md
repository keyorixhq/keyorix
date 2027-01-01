## The web UI's CSRF token is bound to the session

The `csrf_token` cookie and the `X-CSRF-Token` header now carry
`v1.<key id>.<HMAC>`, derived from the session, instead of a random value the
server only compared with the cookie. A cookie-authenticated change (POST, PUT,
PATCH, DELETE under `/api/v1`, and `/auth/logout`) whose header is not the token
of its own session is refused with `403 CSRF token mismatch`, even when the
cookie carries the same value.

What you will see after the upgrade:

- A browser tab that was open before the upgrade still holds the old random
  token. Tokens minted before the upgrade are refreshed on the next request:
  its first request after the upgrade hands it the new one; if that first
  request is a change, it is refused once and the user retries or reloads the
  page once. Nobody is signed out.
- The first signed-in request creates the HMAC key in the database
  (`system_metadata` row `csrf_hmac_keyring`); replicas share it. No
  configuration change is needed and there is no new configuration key.
- Clients that use `Authorization: Bearer` (CLI, personal access tokens,
  machine identities, CI) are not affected.
- A script that drives the API with the session cookie must send the
  `csrf_token` value from a response of its own session, as the web client
  does; a value saved before the upgrade no longer passes.

Mixed-version window (replicas on both releases behind one load balancer): a replica
on the previous release accepts a new-format token, because it only checks that the
header equals the cookie (`server/middleware/csrf.go` at v0.97.0, `subtle.ConstantTimeCompare`
of header and cookie); a replica on this release refuses a change whose token was
minted by an older replica at sign-in (the previous release sets the cookie only at
login, `server/middleware/session_cookie.go` at v0.97.0), once, until that session's
first request on a new replica hands it the new token. The user retries or reloads;
nobody is signed out. The shared keyring row is not read by older replicas.

Rolling back to the previous release needs nothing: it ignores the row and goes
back to plain double-submit, and browsers keep working (the new token is echoed
in both places). Key handling and troubleshooting:
[operator/csrf-session-binding.md](../operator/csrf-session-binding.md).
