# Revocation-completeness oracle

One property, checked over bounded operation sequences in virtual time:

> After any operation that revokes or restricts a principal, no access path
> authorises that principal, or any credential derived from it, at any later
> virtual time.

Code: `server/http/revoke_oracle_test.go` (driver) and
`server/http/revoke_oracle_model_test.go` (model and its unit tests).

## Principals and derivation

| Principal | Role in the world |
|---|---|
| `admin` | holds the `admin` role, can start impersonation |
| `target` | an ordinary user, impersonated by `admin` |
| `user` | an ordinary user, never impersonated (control) |

A root account (`testadmin`) is the actor of every administrative operation;
it is not a principal of the property.

Credentials and what they derive from:

| Credential | Owner | Also derived from |
|---|---|---|
| bearer session (login) | the principal | none |
| personal access token | the principal | none |
| impersonation session | `target` | `admin` (the actor) |

A credential *touches* a principal when that principal is its owner or its
actor. An operation on a principal can end every credential that touches it.

## Revoking and restricting operations

| Operation | Core call | Must end |
|---|---|---|
| suspend | `SuspendUser` | every credential that touches p |
| restrict (forced reset) | `RequirePasswordReset` | impersonation sessions p started for someone else; p's own credentials are confined to the setup routes |
| revoke sessions | `RevokeUserSessions` | every session (login or impersonation) that touches p; tokens stay |
| password change | `ChangePassword` | every credential that touches p; lifts a restriction |
| role removal | `RemoveRoleFromUser(admin)` | admin-only routes at once; impersonation sessions `admin` started after the permission-ceiling cache grace |

Minting operations (login, token, impersonate) are in the same alphabet, so a
sequence can create credentials after a revocation and check that the model
and the server agree on whether that is allowed.

## Access paths probed

| Path | How it is probed | Covers |
|---|---|---|
| `http` | `GET /api/v1/auth/tokens` with the bearer credential | full middleware chain, including the auth cache (positive and negative entries) and the setup gate |
| `http-admin` | `GET /api/v1/users` | permission checks on an admin-only route |
| `core` | `ValidateSessionToken` / `ValidatePATToken` | the store-backed check behind the cache |
| `reauth` | `ReauthorizeImpersonation(admin, target)` | the per-request re-check of the impersonating admin |

Every probe compares the outcome with the model's expectation for that
credential on that path: must allow, must deny, or no verdict.

## Virtual time

The router, the core and an in-memory SQLite store run inside a
`testing/synctest` bubble (`internal/testutil/synctestfuzz`), so the auth
cache and the core clock both read virtual time. A step can advance the clock
by one of:

| Advance | Why |
|---|---|
| 0 | the instant after the operation |
| 5 s | inside the negative-cache (tombstone) window |
| 11 s | just after the tombstone expires |
| 31 s | just after a positive cache entry expires |
| 61 s, 91 s | after the permission-ceiling cache, and after ceiling plus positive cache |
| 1 h + 1 s | after the impersonation session TTL |
| 25 h | after the login session TTL |

The probes run after every operation and again after every non-zero
advance. Credential expiry is never asserted: within 2 s of a credential's
own expiry, and after it, the model gives no verdict for a live credential.
A dead credential must be refused at every later time, whatever its expiry.

## Model

`rvModel` tracks the virtual time, each minted credential (kind, owner, actor,
expiry, and the time it must be dead from), and the suspended, restricted and
demoted state of each principal. Each operation is applied to the model only
when the server accepted it. The model also decides whether a credential
may be minted (`mayStart`): a login the server grants to a principal the
model holds suspended is a failure; token and impersonation requests the
model forbids are not sent.

The model is unit-tested on its own (`TestRVModel_Expectations`): one case per
operation, plus the grace window, expiry and earliest-kill rules.

## Running

| Test | What |
|---|---|
| `TestRevokeOracle_NamedSequences` | hand-written sequences, one per operation family |
| `TestRevokeOracle_RandomSequences` | seeded random sequences up to length 8 (`REVOKE_ORACLE_SEQUENCES`, default 48; `REVOKE_ORACLE_SEED`) |
| `FuzzRevokeOracleSequence` | the same driver under `go test -fuzz` |

A failure prints the sequence with virtual timestamps, the credential, the
path and the server's answer.

### Excluded combination

The model has no combined suspended-and-restricted state, so the driver does
not apply `restrict` to a principal it holds suspended. Adding that state to
the model is listed under "Not yet driven".

## Historical check

Each fix below was run with the oracle at its parent commit (expected to fail)
and at the fix commit (expected to pass):

| Fix | Parent (fails) | Fix (passes) | Sequence | Adaptation |
|---|---|---|---|---|
| admin account state in the impersonation re-check | `34a76bf6c` | `a7cbdf45e` | `impersonator-restricted` | the `synctestfuzz` helper copied in |
| cache eviction of impersonation sessions on session revocation (#1407) | `d276aacfb` | `3dfa7799d` | `impersonator-sessions-revoked` | helper copied in; pre-existing APIs (token-cache clearer, re-check function, PAT validator arity) shimmed; test DB closed in a cleanup |

## Not yet driven

- Lease holders (`RevokeAllLeases`) and secret reads under a lease.
- Token revocation and impersonation end through their HTTP handlers (the
  core calls leave cache eviction to the handler).
- gRPC streams and their periodic re-check.
- Cross-replica cache invalidation (needs more than one process).
- API keys other than personal access tokens.
- `restrict` after `suspend` on the same principal (see above).
