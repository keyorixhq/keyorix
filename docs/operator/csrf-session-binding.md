# CSRF tokens bound to the session

What the web UI's CSRF token is, where its key lives, and what to do when the
key has to change or the CSRF check refuses requests.

## What changed

A browser that is signed in to the web UI holds two cookies: the HttpOnly
session cookie `kx_session` and the readable `csrf_token`. The web client copies
`csrf_token` into the `X-CSRF-Token` header of every change (POST, PUT, PATCH,
DELETE). Until this release the server only checked that the header equalled the
cookie (plain double-submit). Anyone who could set a cookie for the server's host
name, for example from a sibling subdomain or over a plain-HTTP hop, could pick
both values and pass.

The token is now derived from the session:

```
v1.<key id>.<HMAC-SHA256(key, session cookie value)>
```

The server recomputes it for the session on the request and refuses a change
whose header does not match, with the same `403 CSRF token mismatch` as before. A
token minted for another session, a value someone chose, and the random value
issued before this release are all refused. The `csrf_token` cookie is no longer
compared at all; it is only how the browser learns its token.

What stays the same:

- Clients that authenticate with `Authorization: Bearer` (personal access
  tokens, machine identities, the CLI, CI) send no session cookie and are not
  subject to the CSRF check.
- Plain-HTTP installs keep working: the design does not use the `__Host-`
  cookie prefix, which browsers accept only over HTTPS. `Secure` on the
  `csrf_token` cookie follows the session cookie, as before.
- The sign-in endpoints outside `/api/v1` (`/auth/login`, `/auth/refresh`,
  `/auth/password-reset`, `/auth/mfa/verify`, the WebAuthn login and
  passwordless steps, `/system/init`, `/auth/setup/consume`) never carried a
  CSRF check and still do not. Each is authorised by something other than a
  session (a password, a single-use challenge or setup token), and there is no
  separate pre-session CSRF token. `/auth/logout` is checked like `/api/v1`.
  Login CSRF on these routes is a known limitation, handled with the sign-in
  handlers.
- The SSO callback (`/auth/sso/{provider}/callback`) and the SAML ACS
  (`/auth/saml/{provider}/acs`) carry no session CSRF token either, but they
  are bound to the browser that started the sign-in: starting it sets a
  short-lived HttpOnly cookie holding the pending login's state, and the
  callback or ACS accepts the sign-in only from a browser that sends that
  cookie with the same value, checked before the state is used up. A sign-in
  delivered by another browser is refused and stays valid for the browser that
  started it (`docs/upgrading.d/sso-login-bound-to-browser.md`). Over HTTPS
  the cookie is named `__Host-kx_sso_bind`, which only this exact host can set,
  so a sibling subdomain cannot plant one, and a cookie named `kx_sso_bind` is
  not read there (`docs/upgrading.d/sso-bind-cookie-host-prefix.md`). Over
  plain HTTP browsers refuse the `__Host-` prefix, so the name stays
  `kx_sso_bind`, and anyone who can set cookies for the host can still plant
  one: serve the web UI over TLS.
- SAML needs HTTPS for this. The ACS is a cross-site POST from the identity
  provider, which only a `SameSite=None; Secure` cookie accompanies. On a
  request that is not HTTPS (plain HTTP, or a TLS-terminating proxy that is not
  listed in `server.http.trusted_proxies`, whose `X-Forwarded-Proto: https` is
  then ignored) the SAML cookie falls back to `SameSite=Lax`, the ACS POST
  arrives without it, and the sign-in is refused. The server then logs a
  `WARNING` naming both causes and `server.http.trusted_proxies`, at most once
  a minute. OIDC is not affected: its callback is a top-level GET, which a Lax
  cookie accompanies.

## Where the key lives

The keys are in the database, in the `system_metadata` row with key
`csrf_hmac_keyring`:

```json
{"keys":[{"id":"<8 hex>","key":"<32 bytes, base64>"}]}
```

- The first request with a session cookie after the upgrade creates the row
  with one random key. Replicas that do this at the same moment settle on one
  row by compare-and-set, so every replica and every restart mints and verifies
  the same tokens. No configuration key is involved.
- The first key mints new tokens. A second key, if present, is the previous
  one: it still verifies, and the browser holding such a token gets a fresh one
  with its next response.
- The key is stored in plain text, like the rest of `system_metadata`. It cannot
  forge a token on its own: a token is bound to the raw session cookie, and the
  database holds only a hash of each session. Treat the row as you treat the
  rest of the database: it is in every database backup, and a restore brings
  back the key that was current then (open sessions keep working, or pick up a
  new token on their next request).

Each server process loads the row on its first request that needs it and keeps
it in memory until it stops. Until the row can be read, cookie-authenticated
changes are refused (fail closed) and no `csrf_token` cookie is handed out;
reads keep working. The next request tries again.

## Replacing the key

Rotate the key with the offline admin command. Stop the server first (like every
admin command it refuses to run beside a live server unless `--force` is given):

```
keyorix-server admin rotate-csrf-key --dry-run   # shows what would change, changes nothing
keyorix-server admin rotate-csrf-key --confirm
```

Without `--confirm` (or `--dry-run`) the command refuses to rotate and says why:
the rotation needs every replica restarted afterwards, so it asks you to
acknowledge that. `--dry-run` reads the stored ring and prints which key becomes
the previous one and whether an older key would be dropped; it writes nothing, no
audit event included. If the stored row does not parse, the command (dry run or
not) refuses with the reason, exits non-zero and leaves the row as it is; see
Troubleshooting.

The command puts a fresh key at the front of the ring and keeps the key it replaces as the
only previous one, so a token issued under the previous key still verifies and
signed-in browsers are not refused: each gets a fresh token with its next
response. A second rotation drops the oldest key. The rotation is recorded in the
audit chain (`admin.csrf.rotate_key`) before it is made; an audit outage refuses
it with the ring unchanged. The command prints no key.

### Restart every replica after a rotation

**A running server keeps the ring it loaded until it restarts.** The command
changes the database row only; it cannot reach a running process. **Every replica
needs one restart after a rotation, all N of them**, not just one. The standard
sequence (stop all replicas, rotate, start all) does this by itself. If you
rotate with `--force` while replicas run, restart them straight afterwards; a
rolling restart is fine, because a restarted replica accepts tokens of both keys.
The command prints this reminder after a rotation and after a dry run.

What happens to a replica that is not restarted:

- It keeps minting and verifying under the old ring. A restarted replica accepts
  the tokens it mints (the old key is the previous one), but it refuses a change
  whose token was minted under the new key by a restarted replica with
  `403 CSRF token mismatch`.
- Behind a load balancer this shows up as intermittent single refusals: a user
  whose token was refreshed by a restarted replica is refused when the request
  lands on the stale one. The user retries and it usually works. Nothing is lost
  and nobody is signed out. It lasts until the stale replica is restarted.
- A second rotation before the stale replica is restarted makes it worse: the
  ring then drops the old key, so replicas restarted after the second rotation
  refuse every token the stale replica mints, until it is restarted too.

To check that a replica restarted after the rotation, compare its process start
time with the time of the `admin.csrf.rotate_key` audit event.

To discard every old key at once (for example after the database copy that held
them was exposed), rotate twice, or delete the row and restart every replica at
the same time:

```sql
DELETE FROM system_metadata WHERE key = 'csrf_hmac_keyring';
```

The first request with a session cookie after the restart creates a new key. Each
browser's next response carries a token under the new key; a change sent with the
old token in the meantime is refused once and the refusal itself carries the new
token, so the user retries (or reloads the page) once.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| One `403 CSRF token mismatch` right after the upgrade, then fine | The browser still held the random pre-upgrade token; the refusal carried the new one | Nothing; the next try works. Reloading the page also fixes it. |
| Every change from the web UI is refused, reads work | The server cannot read `csrf_hmac_keyring` (database unavailable, or the row is damaged) | Check database connectivity first. A damaged row is never overwritten automatically, and `admin rotate-csrf-key` refuses it too: delete the row as in "Replacing the key" and restart every replica. |
| Changes are refused on some requests and not others, behind a load balancer | Replicas hold different keys (a replica was not restarted after `admin rotate-csrf-key`, or after the row was deleted) | Restart every replica; see "Restart every replica after a rotation". |
| `admin rotate-csrf-key` exits with "the stored CSRF key ring cannot be read" | The row does not parse; the command left it untouched | Delete the row as in "Replacing the key" and restart every replica. |
| A script that uses the session cookie gets 403 | The script echoes the cookie value as `X-CSRF-Token`, which still works, but sends a value it saved before the upgrade or from another session | Read `csrf_token` from the latest response, or switch the script to a Bearer token. |

Code: `server/middleware/csrfguard/csrfguard.go` (the check),
`server/middleware/csrfguard/keyring.go` (the token and its MAC),
`server/middleware/csrf.go` (the cookie, loading the ring),
`server/middleware/csrf_keyring.go` (the stored ring), `server/admin/csrf_rotate_key.go` (the rotation command). Invariant:
`server/middleware/INVARIANTS.d/INV-MW-csrf-token-bound-to-session.md`.
