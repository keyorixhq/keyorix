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
  passwordless steps, `/system/init`, `/auth/setup/consume`, the SSO and SAML
  callbacks) never carried a CSRF check and still do not. Each is authorised by
  something other than a session (a password, a single-use challenge or setup
  token, the identity provider's signed answer), and there is no separate
  pre-session CSRF token. `/auth/logout` is checked like `/api/v1`. Login CSRF
  on these routes is a known limitation, handled with the sign-in handlers.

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

Rotate the ring with the offline admin command (for example on a schedule, or
after a database copy was exposed):

```
keyorix-server admin csrf rotate-keyring --dry-run     # shows the decision, changes nothing
keyorix-server admin csrf rotate-keyring --confirm
```

Like the other `admin` commands it needs the database to itself: stop every
replica first (or pass `--force` where the command's lock allows it, see
below). It writes the audit event `admin.csrf_keyring_rotated` before it
changes anything; if that write fails the ring is left as it was and the command
exits non-zero. It prints the new current key id (the 8 hex characters that are
also inside every token) and never key bytes; `--dry-run` writes no audit event.
It refuses a stored row that does not parse and leaves it untouched (see
Troubleshooting).

The current key becomes the previous one and a new key becomes the current one.
The ring holds two keys at most, so a second rotation drops the key that was
already previous. Nobody is signed out. A browser holding a token under the
previous key is still accepted and gets a token under the new key with its next
response. A token under a key that was dropped is refused once; the refusal
itself carries a fresh token, so the user retries (or reloads the page) once.
Rotate twice in a row only when you want that: it retires every token minted
before the first rotation.

### Restart every replica after a rotation

Each replica loads the ring on its first request and keeps it until it stops.
**Every replica needs one restart after a rotation**, all N of them: the command
changes the database row only, it cannot reach a running process. The standard
sequence (stop all, rotate, start all) does this by itself. If you rotate with
`--force` while replicas run, restart them straight afterwards; a rolling restart
is fine, because a restarted replica accepts tokens of both keys.

What happens to a replica that is not restarted:

- It keeps minting and verifying under the old ring. It refuses a change whose
  token was minted under the new key (by a restarted replica) with
  `403 CSRF token mismatch`, and the refusal carries a token under its old key.
- Behind a load balancer this shows up as intermittent single refusals: a token
  refreshed by a restarted replica is refused by the stale one, and the other way
  round, until the stale replica is restarted. The user retries and it works.
  Nothing is lost and nobody is signed out.
- A second rotation before the stale replica is restarted makes it worse: the
  restarted replicas no longer accept the old key at all, so every token the stale
  replica hands out is refused by them.

To check a replica restarted after the rotation, compare its process start time
with the time of the `admin.csrf_keyring_rotated` audit event.

### Discarding the row instead

If the row is damaged, or you want a ring with no trace of the old keys at all
(rotation keeps one old key for a while), delete the row and restart every
replica at the same time:

```sql
DELETE FROM system_metadata WHERE key = 'csrf_hmac_keyring';
```

The first request with a session cookie after the restart creates a new key, and
every token minted before it is refused once. A replica still running with the
old key in memory hands out tokens the others refuse, until it is restarted too.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| One `403 CSRF token mismatch` right after the upgrade, then fine | The browser still held the random pre-upgrade token; the refusal carried the new one | Nothing; the next try works. Reloading the page also fixes it. |
| Every change from the web UI is refused, reads work | The server cannot read `csrf_hmac_keyring` (database unavailable, or the row is damaged) | Check database connectivity first. A damaged row is never overwritten automatically (and `admin csrf rotate-keyring` refuses it): delete it as in "Discarding the row instead" and restart every replica. |
| Changes are refused on some requests and not others, behind a load balancer | Replicas hold different keys (a replica was not restarted after `admin csrf rotate-keyring`, or after the row was deleted) | Restart every replica; see "Restart every replica after a rotation". |
| A script that uses the session cookie gets 403 | The script echoes the cookie value as `X-CSRF-Token`, which still works, but sends a value it saved before the upgrade or from another session | Read `csrf_token` from the latest response, or switch the script to a Bearer token. |

Code: `server/middleware/csrfguard/csrfguard.go` (the check),
`server/middleware/csrfguard/keyring.go` (the token and its MAC),
`server/middleware/csrf.go` (the cookie, loading the ring),
`server/middleware/csrf_keyring.go` (the stored ring),
`server/admin/csrf_rotate_keyring.go` (the rotation command). Invariant:
`server/middleware/INVARIANTS.d/INV-MW-csrf-token-bound-to-session.md`.
