# ADR-030: Machine-token authentication + machine RBAC

**Status:** Accepted
**Date:** 2026-06-10
**Context:** ADR-023 introduced machine identities (a `machine_identities` table,
a lifecycle state machine, CLI, audit `actor_type`) but deferred the actual
**authentication** path every time: a machine identity exists as a record but
cannot sign in or call the API. This ADR closes that gap.

## Context

Human principals authenticate with session tokens or personal access tokens
(ADR-027); a bearer token is hashed, looked up, and resolved to a `UserContext`
carrying the user's roles, and `core.Authorize(userID, permission, scope)`
gates every protected operation. Machine identities have none of this — no
credential, no validation path, no way to be authorized.

Two machine-auth modes are worth supporting:

1. **Opaque bearer tokens** — issued by Keyorix, presented as `Authorization:
   Bearer kx_machine_…`, validated by hash lookup. Mirrors the PAT path. Works
   anywhere, no external dependency.
2. **OIDC / Kubernetes projected service-account tokens** — a workload presents
   a cluster-issued JWT, verified against the issuer's JWKS and mapped to a
   machine identity by `(issuer, subject)`. No long-lived secret to distribute.

**This ADR delivers mode 1 (opaque tokens) plus the machine-RBAC foundation
both modes need.** Mode 2 (OIDC federation) is a follow-up (ADR-031) that reuses
this foundation — it only adds a different way to *resolve a request to a
machine principal*; issuance/authorization/audit are identical.

## Decision

### Credentials — `machine_identity_credentials`

A new table holds hashed machine tokens (never plaintext), mirroring
`personal_access_tokens`: `machine_identity_id`, `token_hash` (SHA-256 hex,
unique), `token_prefix` (display, e.g. `kx_machine_ab12cd`), `expires_at`
(nullable = non-expiring; *a token issued without a lifetime expires after
90 days, see Amendment 2026-12-24*), `revoked`, `last_used_at`, `created_at`. Raw tokens
are `kx_machine_` + base64url(32 random bytes), shown once at issuance. A machine
may hold several active credentials (rotation).

Issuance requires the machine to be in state `active`. Validation requires the
credential to be un-revoked + unexpired **and** the machine still `active`, so
suspending/revoking the identity instantly disables all its tokens. *(Made more
precise by Amendment 2026-12-24: re-activation restores the identity's own
tokens; tokens it issued to peers stay revoked.)*

### Authorization — `machine_identity_roles` + actor-aware authorize

Roles cannot be keyed to `user_id` for machines (id spaces overlap). A parallel
grant table `machine_identity_roles` mirrors `user_roles`:
`(machine_identity_id, role_id, project_id, environment_id)` composite PK, same
0-sentinel global scope.

Authorization is generalized to a **principal**: `AuthorizePrincipal(ctx,
actorType, principalID, permission, scope)`. For `user` it is the existing
logic; for `machine_identity` it resolves `machine_identity_roles` at scope
(admin-role bypass deliberately does **not** apply to machines — a machine is
never a global admin). `Authorize(userID, …)` is kept as a thin wrapper
(`AuthorizePrincipal(ActorTypeUser, …)`) so every existing user call site is
unchanged. The ~7 call sites that gate operations (the two permission
middlewares + a handful of in-handler checks) switch to the principal form,
reading actor type + principal id from the request context.

### Request principal

`UserContext` gains `ActorType` and `MachineIdentityID *uint`. For a machine
request `UserID` is 0, `MachineIdentityID` is set, `Roles` carries the machine's
granted roles, and the middleware tags the context `WithActorType(machine_identity)`
so every audit event the request produces is correctly actored (ADR-023 plumbing,
now finally exercised).

### Middleware hook

`validateToken` routes by prefix: `kx_machine_` → `ValidateMachineToken`
(the new path), `kx_pat_` → PAT, else session. The machine path builds a
machine `UserContext`. The token cache keys on the SHA-256 of the bearer, same
as the others.

### HTTP surface (under the existing project-scoped machine-identity group)

- `POST   /projects/{id}/machine-identities/{machineId}/tokens` — issue (returns the raw token once)
- `GET    /projects/{id}/machine-identities/{machineId}/tokens` — list (metadata only; never the token)
- `DELETE /projects/{id}/machine-identities/{machineId}/tokens/{tokenId}` — revoke
- `POST   /projects/{id}/machine-identities/{machineId}/roles` — grant a role at the project scope
- `DELETE /projects/{id}/machine-identities/{machineId}/roles/{roleId}` — remove

Issuance/role-management require `roles.assign` at the project scope (the same
gate as human role assignment). Every mutation is audited
(`machine_identity.token_issued` / `…token_revoked` / `…role_granted` /
`…role_removed`).

## Consequences

- A CI/automation/K8s workload can now hold a Keyorix identity, be granted a
  least-privilege project role (e.g. `project_viewer` to read deploy secrets),
  and authenticate — the core ADR-023 promise, finally usable.
- Machines get **no admin bypass** and are project-scoped by construction, so a
  leaked machine token is bounded to its grants.
- Suspending/revoking a machine identity disables all its tokens immediately
  (validation re-checks machine state every request; the token cache TTL bounds
  the window). *(Replaced by Amendment 2026-12-24: a cache hit re-checks too, so
  there is no window.)*
- Blast radius is contained: `Authorize` stays source-compatible; only the gate
  call sites become principal-aware.
- **Out of scope (follow-up ADR-031):** OIDC/Kubernetes-JWT federation —
  verifying an external cluster token against JWKS and mapping `(iss, sub)` to a
  machine identity. It builds directly on this foundation (same credentials are
  unnecessary; same `machine_identity_roles` + `AuthorizePrincipal` authorize
  it; same audit actoring), so it is additive, not a rework.

## Amendment 2026-12-24 (ADR-AMEND-1): default token lifetime, and lifecycle as built

### Built: a token issued without a lifetime expires after 90 days

Decision by Andrei, 2026-12-24. Built by MACHTOKEN-DEFAULT-1 (2026-12-24).

- A machine token issued without a lifetime expires **90 days** after issuance.
- A token that never expires is issued only when the caller asks for it
  explicitly.
- Tokens already issued do not change: a stored `expires_at` of NULL stays
  non-expiring.

Wire form. Before this change `expires_in_days` 0 or absent meant "never
expires" on every transport. gRPC cannot tell 0 from absent, so 0 cannot keep a
meaning of its own. The form as built, with one source for the rule,
`MachineTokenExpiresAt` (`internal/core/machine_token_lifetime.go`), called by
both the HTTP and the gRPC handler:

| Request | Result |
|---|---|
| `expires_in_days` absent or 0, `never_expires` absent/false | expires after 90 days |
| `expires_in_days` = N (1..36500) | expires after N days |
| `never_expires` = true, `expires_in_days` absent or 0 | never expires |
| `never_expires` = true and `expires_in_days` > 0 | refused as invalid input |

- `never_expires` is a separate boolean on every transport: HTTP JSON
  `never_expires` (`openapi.yaml`), gRPC `bool never_expires = 6` on
  `IssueMachineTokenRequest`, CLI `--never-expires` (refused together with
  `--expires-in-days` before any request), and the "Never expires" choice in the
  web form's lifetime select (default "90 days").
- The CLI and the web form show the resulting expiry with the issued token.
- The `machine_identity.token_issued` and `machine_identity.token_rotated` audit
  rows name the lifetime: `token expires <RFC 3339>` or `token never expires`.
- The migration tool (`keyorix-migrate`) asks for 90 days explicitly for the
  credentials it issues; it never asks for a never-expiring one.
- There are no customers yet, so compatibility with old clients is not a reason
  to keep the old meaning of 0.
- Tests: `TestMachineTokenExpiresAt`
  (`internal/core/machine_token_lifetime_test.go`),
  `TestIssueMachineToken_HTTP_LifetimeForms`
  (`server/http/handlers/machine_token_default_lifetime_test.go`),
  `TestGRPCIssueMachineToken_NoLifetime_Expires90Days` and
  `TestGRPCIssueMachineToken_ExpiresInDaysBounds` (`server/grpc/services`),
  `TestIssueMachineToken_AuditRowNamesTheLifetime` (`internal/core`).

### As built (origin/main, 2026-12-24)

- **Re-activation restores the identity's own tokens.** Suspending an identity
  does not revoke its own credentials: validation (`ValidateMachineToken`)
  refuses them while the state is not `active`, and they work again once the
  identity is made `active`. Allowed transitions are pending→active/revoked,
  active→suspended/revoked and suspended→active/revoked
  (`TransitionMachineIdentity`, `internal/core/machine_identities.go`).
- **Suspending or revoking an identity revokes the tokens it issued to
  others.** A token minted by the identity's credentials for a peer identity is
  revoked in the same transaction, with a `machine_identity.token_revoked`
  audit row and a cache eviction each. Re-activation does not bring those peer
  tokens back. Test:
  `TestTransitionMachineIdentity_SuspendRevokesIssuedPeerTokens`
  (`internal/core/machine_identity_suspend_lineage_test.go`), which also pins
  the re-activation point above.
- **Revocation is re-checked on a cache hit.** A cached machine token is
  re-checked for revoked, expired and identity state on every request
  (`CurrentMachineTokenRestriction`), so revocation and suspension take effect
  on the next request, not after the cache TTL. Tests:
  `TestAuthentication_MachineTokenRevokedAfterCache_DeniedOnCacheHit`
  (`server/middleware/g18_cache_hit_revocation_test.go`),
  `TestCacheHit_MachineIdentityInactive_IsDefinitiveNotTransient`
  (`server/middleware/cache_hit_transient_refused_test.go`).
