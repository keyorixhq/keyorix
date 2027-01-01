# SCIM offboarding: what a deactivation actually kills

This page records a walk of SCIM offboarding against a real, native `keyorix-server`
(no mocks inside the server; the identity provider was a local mock OIDC provider and the
SCIM client was plain `curl`). It answers one question: after the directory deactivates or
deletes a user over SCIM, which of that user's credentials still work, and for how long.
It follows the SSO walk in [howto-sso-oidc.md](howto-sso-oidc.md#groups-roles-and-scim-offboarding).

The walk ran twice on the same build (`origin/main` at the time of the PR that added this
page): once on SQLite and once on PostgreSQL (one database, dropped afterwards). On
PostgreSQL the per-principal HTTP rate limit (`server.http.ratelimit.enabled: false`) was
off so the timing loop was not throttled; on SQLite it was on (50 requests/s, burst 100).

## Setup

One SSO provider `mock` with `scim_offboarding: true`, `group_sync: true` and
`group_role_map: {idp-auditors: system_auditor}`. Each "leaver" was a non-admin account that
signed in through SSO (so the account is linked as `sso:mock:<sub>`) and held, at the start
of every case:

| credential | how it was obtained | replayed against |
|---|---|---|
| web session 1 and 2 | two separate SSO sign-ins | `GET /api/v1/auth/profile` |
| password session | `POST /auth/login` (the account also had a native password and TOTP) | `GET /api/v1/auth/profile` |
| PAT | `POST /api/v1/auth/tokens` | `GET /api/v1/auth/profile` |
| step-up grant | `POST /api/v1/auth/mfa/stepup` on session 1 | `GET /api/v1/secrets/<restricted>?include_value=true` on session 1 (403 without the grant, 200 with it) |
| received share | another user's `POST /api/v1/secrets/<id>/share` to the leaver (`permission: read`) | `GET /api/v1/shared-secrets` with the PAT, and `GET /api/v1/secrets/<shared>?include_value=true` on session 2 |
| open audit stream | gRPC `AuditService/StreamAuditLogs` with the PAT (the leaver held `project_admin`, which carries `audit.read`) | events received, and the stream's end status |
| machine token | the leaver created a machine identity in its project, gave it `project_viewer` and minted a token (`POST /api/v1/projects/<id>/machine-identities`, `.../roles`, `.../tokens`) | `GET /api/v1/secrets/<id>?include_value=true` |

Some cases also had a second, JIT-provisioned SSO user (`auto_provision`) with two web
sessions; the same SCIM call was sent for it right after the leaver's.

## The SCIM requests

All with `Authorization: Bearer <scim token>` and `Content-Type: application/scim+json`,
one case per leaver:

```text
(a1) PATCH /scim/v2/Users/<id>
     {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
      "Operations":[{"op":"replace","path":"active","value":false}]}
(a2) PATCH /scim/v2/Users/<id>
     {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
      "Operations":[{"op":"replace","value":{"active":false}}]}
(b)  PUT /scim/v2/Users/<id>
     the resource from GET /scim/v2/Users/<id> without "meta", with "active": false
(c)  DELETE /scim/v2/Users/<id>
(d)  PATCH (path form) and PUT with "active": true, on a deactivated and on a deleted user
```

## Results per credential

Status codes from a replay right after the SCIM response. Identical on SQLite and
PostgreSQL unless a cell says otherwise.

| credential | before | (a1) PATCH path | (a2) PATCH value | (b) PUT | (c) DELETE |
|---|---|---|---|---|---|
| SCIM response | | 200 | 200 | 200 | 204 |
| web session 1 | 200 | 401 | 401 | 401 | 401 |
| web session 2 | 200 | 401 | 401 | 401 | 401 |
| password session | 200 | 401 | 401 | 401 | 401 |
| PAT | 200 | 401 | 401 | 401 | 401 |
| step-up grant (restricted read) | 200 | 401 | 401 | 401 | 401 |
| share: list with PAT | 200 | 401 | 401 | 401 | 401 |
| share: value on session 2 | 200 | 401 | 401 | 401 | 401 |
| JIT user's two sessions | 200 | 401 | 401 | 401 | 401 |
| open audit stream | events | **kept delivering, ended later** | **same** | **same** | **same** |
| machine token the leaver minted | 200 | **200** | **200** | **200** | **200** |

### Revocation gap

For each case a loop sent requests round-robin with session 1, session 2, the password
session, the PAT and the machine token, over kept-alive connections, from 1.5 s before the
SCIM call until a few seconds after it. Times are measured from the moment the SCIM request
was sent.

| DB | case | user-credential requests in the loop | SCIM call took | last 200 | first 401 | 200s after the SCIM response |
|---|---|---|---|---|---|---|
| PostgreSQL | a1 | 3344 | 122 ms | 71 ms (PAT) | 95 ms | 0 |
| PostgreSQL | a2 | 2368 | 78 ms | 44 ms (PAT) | 44 ms | 0 |
| PostgreSQL | b | 6568 | 124 ms | 69 ms (password session) | 70 ms | 0 |
| PostgreSQL | c | 1320 | 80 ms | 51 ms (password session) | 71 ms | 0 |
| SQLite | a1 | 30052 (7562 were 429) | 26 ms | none after the request was sent | 11 ms | 0 |
| SQLite | a2 | 31064 (7695 were 429) | 24 ms | none after the request was sent | 11 ms | 0 |
| SQLite | c | 3032 (683 were 429) | 165 ms | 18 ms (session 2) | 35 ms | 0 |

Longest observed survival of a user credential after the SCIM response: **0 ms**. Every
200 seen after the request was sent was answered while the deactivation transaction was
still running, and no request answered after the response got a 200. The SQLite run had the
rate limiter on, so some loop slots were spent on 429s. The SQLite `PUT` timing was
discarded: its window included the `GET` that built the `PUT` body. The `PUT` replay
itself (all 401) stands, and the PostgreSQL `PUT` was timed cleanly.

### The audit stream: up to 30 seconds

An open `StreamAuditLogs` is authenticated once when it opens and re-checked on a 30-second
ticker (`server/grpc/services/audit_service.go`, `auditStreamReauthInterval`; invariant
INV-GRPCSVC-06 promises termination "within one fallback-poll interval"). Until that tick
it keeps sending new audit events to the deactivated user, including other principals'
events:

| DB | case | events received after the SCIM call | last event | stream ended (`PermissionDenied: account is no longer active`) |
|---|---|---|---|---|
| SQLite | a1 | 3 | +4.1 s | +27.1 s |
| SQLite | a2 | 3 | +3.7 s | +22.1 s |
| SQLite | b | 27 | +21.3 s | +21.4 s |
| SQLite | c | 4 | +20.4 s | +21.0 s |
| PostgreSQL | a1 | 3 | +6.4 s | +12.7 s |
| PostgreSQL | a2 | 2 | +6.5 s | +15.8 s |
| PostgreSQL | b | 2 | +7.1 s | +13.3 s |
| PostgreSQL | c | 5 | +21.8 s | +23.3 s |

The window is bounded by the ticker (30 s) and matches the documented invariant; it is the
only user credential that outlives the SCIM response. Plan for it: a user removed over SCIM
can read the live audit feed for up to 30 seconds afterwards.

### The machine token

A machine token belongs to the project's machine identity, not to the user who minted it,
so deactivating or deleting the user does not touch it: it answered 200 throughout and
after every case. Revoke the tokens of machine identities a leaver created as a separate
step: `DELETE /api/v1/projects/<id>/machine-identities/<machineId>/tokens/<tokenId>` by an
administrator answered 200, and the token answered 401 on its next request. Whether
offboarding should also cover machine identities the user created is an open product
question, not a behaviour of this release.

## Re-activation (d)

- **SCIM cannot re-activate an SSO-linked account.** `PATCH` and `PUT` with `active: true`
  answered `404` (`user not found`) for every deactivated and deleted `sso:` account, on
  both databases. Under `scim_offboarding` SCIM may only deactivate or delete such an
  account; bringing it back is an administrator action.
- **`POST /api/v1/users/<id>/reactivate` alone is not enough.** It sets the account state
  back to `active` but leaves the account disabled (`active: false`): password sign-in
  answers 401 and SSO sign-in is refused with `an internal error occurred`.
- **The administrator re-enable is `reactivate` followed by `PUT /api/v1/users/<id>`
  with `{"active": true}`.** After it, every old credential (both web sessions, the
  password session, the PAT, the step-up grant, the share access on old sessions) still
  answered 401; old sessions and the PAT do not come back.
- **A deleted account comes back with `POST /api/v1/users/<id>/restore`** in state
  `password_reset_required`; again no old credential works.
- **The way back in is a fresh SSO sign-in, with nothing carried over.** After the
  administrator re-enable, a new SSO sign-in succeeded on both databases and gave one new
  session (the session list showed only it). The restricted secret answered `403` on that
  session: the old step-up grant was gone and a new step-up is needed. The token list
  showed the old PAT as `revoked: true`.
- **A restored (previously deleted) account starts with a pending password change.** It is
  `password_reset_required`, so its fresh SSO session was confined to `change_password`
  (`403 PasswordChangeRequired` on every other call) until the user sets one.

## Not run

- A commercial SCIM client (Entra ID or Okta provisioning). The requests above are the
  shapes those clients send, issued with `curl`.
- The containerised and end-to-end VM setups (pending the e2e VM).
- More than one server replica behind a load balancer during the deactivation.
