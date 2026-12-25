# ADR-027 — Personal Access Tokens

**Status:** Decided (June 2026)
**Author:** Andrei Beshkov
**Related:** ADR-021 (two-tier permission model). Introduced with the My Account page.

---

## Context

The My Account page needs user-owned API credentials: a developer should be able to
mint a long-lived token from the UI and use it as a bearer credential for CLI/CI
access, then revoke it themselves. Two things were missing:

1. **No self-service token exists.** `APIClient`/`APIToken` (service accounts) are
   admin/system-wide and gated behind `users.read`/`users.write`. A regular user
   cannot create or manage them.
2. **No API-token auth path exists at all.** The auth middleware validates only
   opaque session tokens. Service-account `APIToken`s are created but never checked
   on an incoming request — there is no code that authenticates a request by a
   non-session token. So personal access tokens (PATs) are the *first* working
   token-auth credential in the system.

## Decision

Add a dedicated, self-scoped **Personal Access Token** credential.

### New model, not a reuse of `APIToken`
`PersonalAccessToken` is its own table: `UserID`, `Name`, `TokenHash` (unique index),
`TokenPrefix`, `LastUsedAt`, `ExpiresAt`, `Revoked`, `CreatedAt`. `APIToken` is bound
to a service-account `ClientID` and lives in the admin domain; entangling self-service
tokens with it would couple two different lifecycles and authorization models.

### SHA-256 hashing, not bcrypt
The stored value is the **SHA-256 hex** of the raw token. PATs are high-entropy random
secrets (32 random bytes), so a fast hash is appropriate — and, decisively, it allows an
**indexed equality lookup** (`WHERE token_hash = ?`) on every authenticated request.
bcrypt would force a full-table scan on the hot path. The raw token is shown exactly once
on creation and never persisted.

### `kx_pat_` prefix
Raw tokens are `kx_pat_<base64url(32 random bytes)>`. The prefix is load-bearing:
- the auth middleware routes a bearer token to PAT validation iff it starts with `kx_pat_`;
- secret scanners can detect a leaked Keyorix PAT by its prefix.
Session tokens keep their hex format, so prefix discrimination is unambiguous.

### Middleware integration
`validateToken` routes by prefix: `kx_pat_*` → `ValidatePATToken`, otherwise
`ValidateSessionToken`. ~~**Both produce an identical `UserContext`** (UserID / Username /
Email / Roles).~~ *Corrected by Amendment 2026-12-24: both produce a `UserContext` with
the same identity fields (UserID / Username / Email / Roles), but it is not identical:
`SessionAuth`, `SessionSecondFactor` and the PAT's own restriction differ by credential.* Because a PAT resolves to its owner's identity, the existing SHA-256
token cache and all downstream per-scope `core.Authorize` checks work unchanged — there
is no separate authorization path for PATs.

### Full-permission inheritance (v1 limitation)
A PAT inherits the **complete** permission set of its owner. There is no per-credential
scoping: `core.Authorize` resolves permissions per request from the user's role
assignments at the target scope, and there is no enforced mechanism to attach a reduced
set to a credential. The token `Name` is the audit/identification handle. **A PAT can do
everything its owner can do** — surfaced in the create response and the UI. Real PAT
scoping is deferred to a later ADR.

### Revocation latency
**Corrected 2026-09-07 — superseded by G18, not just stale wording.** This
section originally described revocation as bounded by the auth cache's
positive TTL (a cache-hit would keep serving the old, valid verdict until
expiry). That is no longer the behavior: `serveAuthCacheHit` re-checks
`CurrentPATRestriction` on every cache hit, so a revoked PAT is denied on the
very next request regardless of the cache's TTL — proven by
`TestAuthentication_PATRevokedAfterCache_DeniedOnCacheHit`
(`server/middleware/g18_cache_hit_revocation_test.go`). Revoking a PAT still
marks `Revoked = true`. *(Amendment 2026-12-24: the original latency claim this sentence pointed "below" to is no longer in this section; the paragraph above is the whole rule.)*

### `last_used_at` write throttling
`last_used_at` is **not** written on every request (that would turn each authenticated
read into a write and defeat the token cache). It is updated best-effort, at most once
per 30s per token, via a conditional `UPDATE ... WHERE last_used_at < now-30s`. The same
throttling applies to session `last_seen_at`.

## Consequences

- Users can self-manage API credentials from My Account; CLI/CI can authenticate as a
  user without a browser login.
- The middleware now has a token-type dimension, but it is a single prefix branch with a
  shared result shape — low complexity.
- The full-permission-inheritance limitation must be communicated clearly until scoping
  lands; a leaked PAT is as powerful as the owner's session.
  **Update (ADR-042):** optional per-token least-privilege scoping has now landed — a
  PAT may carry a permission allowlist and/or a single-project confinement that narrows
  it below its owner. Full inheritance remains the default for back-compat.

## Amendment 2026-12-24 (ADR-AMEND-1): PAT lifecycle as built

As built on origin/main, 2026-12-24. `ValidatePATToken` (`internal/core/pat.go`)
checks, in this order: revoked, expired, owner active, owner's account state; the
network allowlist (ADR-066) is checked by the caller afterwards. The same checks
run again on every auth-cache hit.

- **An expired PAT is refused** (`ErrPATExpired`), also on a cache hit. Tests:
  `TestValidatePATToken_ExpiredPAT_ReturnsErrPATExpired`
  (`internal/core/pat_expiry_enforce_test.go`),
  `TestAuthentication_PATExpiredAfterCache_DeniedOnCacheHit`
  (`server/middleware/g18_cache_hit_revocation_test.go`).
- **A blocked owner is refused.** A PAT whose owner is inactive, suspended or
  deprovisioned (`AccountLoginBlocked`) authenticates nothing. Tests:
  `TestValidatePATToken_SuspendRevokesTokenAccess`
  (`internal/core/pat_suspend_test.go`),
  `TestCacheHit_PATOwnerSuspended_DeniedAndEvicted`
  (`server/middleware/pat_cache_hit_owner_recheck_test.go`).
- **A restricted owner is restricted.** When the owner must change the password
  (pending first login, or an administrator reset), the PAT still authenticates
  but carries `Restricted`, so it reaches only the endpoints a restricted session
  reaches. Tests: `TestReissueOneTimePassword_PATsFollowAdminPasswordReset`
  (`internal/core/reissue_otp_test.go`), `TestRequirePasswordReset_EvictsPATCache`
  (`internal/core/account_state_test.go`).
- **The owner's own password change revokes all of the owner's PATs**, after the
  password commit, and evicts them from the auth cache. If the revocation fails
  after the commit, `user.password_change_pat_revoke_failed` is audited. Tests:
  `TestChangePassword` ("revokes the user's PATs and evicts them from the auth
  cache", `internal/core/account_test.go`),
  `TestChangePassword_PATRevocationPanicAfterCommitIsAuditedNotEscaped`
  (`internal/core/account_current_password_lockout_test.go`).
- **Revoking a PAT revokes the PATs created with it.** A PAT created by a request
  authenticated with another PAT records it as its parent, cannot outlive it, and
  is revoked in the same transaction as any ancestor. Test:
  `TestCreateOwnPAT_ChildOfCallingPAT_CappedAndRevokedWithParent`
  (`internal/core/token_lineage_f042_test.go`).
- **No edit after creation.** There is no update path for a PAT: HTTP offers list,
  create, revoke one and revoke expired (`/api/v1/auth/tokens`), and gRPC has no
  PAT RPC. Name, scopes, project and environment scope, network allowlist and
  expiry are fixed at creation; to change one, revoke and create a new token. No
  test found that pins the absence of an update route.
- **Revoked and expired are checked before the network allowlist**, so such a
  token is refused as revoked or expired from any address. No test found for the
  order itself.

## What this is not

- Not service accounts. **Update (ADR-113):** service accounts (`APIClient`/
  `APIToken`, `service_accounts_handler.go`) were retired 2026-07-03 (#552) —
  their tokens were never accepted by any authentication path — in favour of
  machine identities (ADR-030). See ADR-113 for the full history.
- ~~Not scoped/least-privilege tokens (deferred).~~ **Scoped tokens shipped in ADR-042.**
- Not OAuth/OIDC tokens (separate M2 work).
