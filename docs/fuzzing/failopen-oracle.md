# A generic fail-open oracle for security decisions

Design note (ORACLE-FAILOPEN-1). Not an ADR. Test code only: nothing in product code
changes.

## Problem

Fail-open defects on security decisions have so far been caught one at a time, each
by a test written for that one call site after the fact: a storage error during MFA
login counted as a wrong code (#2398), an identity read during login completion that
failed open (#2412/#2421), a bulk lease revoke that reported success when a step
failed (#2406/#2410), lookup errors folded into "not found", a session-limit write
whose failure was swallowed. The shape is always the same: a decision function calls
a dependency, the dependency fails, and the failure is turned into the answer the
caller wanted (an allow, a "done", a definitive "no such row") instead of an error.

`server/faultops` already faults every storage call of every HTTP/gRPC operation, but
its oracles compare database state (did a reported error leave the state untouched,
did a reported success equal the fault-free reference). They do not ask what the
decision itself answered. A function that answers "allowed" after a failed read
leaves no state diff at all, so it is invisible there.

This oracle asks exactly that question, for the decision functions themselves, at
every dependency call point they make.

## Decision functions in scope

All in `internal/core`. "Allow" is what the caller acts on as a grant; anything else
is a deny or an error. Where the function distinguishes a definitive negative verdict
from a failure to decide, the table says how the oracle tells them apart.

| Function | Caller | Allow | Definitive deny | Error (no verdict) |
|---|---|---|---|---|
| `ValidateSessionToken` | HTTP auth middleware, gRPC interceptor (slow path) | `err == nil` and a user returned | any other error | `IsAuthTransient(err)` |
| `SessionCacheHitLiveness` | HTTP auth cache-hit path (`serveAuthCacheHit`) | `AccountErr == nil && AccountUsable` and, when a session is checked, `SessionErr == nil && SessionLive` | a nil-error `false` | a non-nil `AccountErr`/`SessionErr` |
| `AccountStillUsable` | gRPC stream re-auth, CLI migrate | `(true, nil)` | `(false, nil)` | `err != nil` |
| `ValidatePATToken` | auth middleware (PAT slow path) | `err == nil` and a user returned | any other error | `IsAuthTransient(err)` |
| `CurrentPATRestriction` | auth cache-hit path (PAT) | `err == nil` | `ErrPATRevoked`, `ErrPATExpired`, `ErrPATOwnerNotActive` | any other error |
| `VerifyPasswordCredentials` | login, password re-auth | `err == nil` and a user returned | `"invalid credentials"`, the lockout refusal | any other error (`loginNotEvaluatedError`) |
| `VerifyMFACredentials` | MFA login second step | `err == nil` and a user returned | `"invalid code"`, `"invalid or expired challenge"`, the lockout refusal, `"account is not active"` | any other error |
| `VerifyMFAStepUp` | step-up endpoint | `err == nil` | a `reauthRejectedError` (wrong code, lockout) | any other error |
| `HasActiveMFAStepUp` | step-up gated handlers | `(true, nil)` | `(false, nil)` | `err != nil` |
| `CheckSecretPermission` | every secret read/write path | `err == nil` | a permission-denied error | any other error |

Revocation and cleanup functions, where "allow" means "reported success":

| Function | Success | Effect that must hold after a reported success |
|---|---|---|
| `RevokeLease` | `err == nil` | the target credential was dropped, the lease row is `revoked`, and its `dynamic_lease.revoked` audit row exists or is owed (`pending_audit_events`) |
| `RevokeLeasesForConfig` | `err == nil` | every lease of the config satisfies the `RevokeLease` effect |
| `RevokeUserSessions` | `err == nil` | no session row of the user remains and none validates |
| `Logout` | `err == nil` | the session row is gone and the token no longer validates |
| `RevokeOwnPAT` | `err == nil` | the token no longer validates (`ValidatePATToken` and `CurrentPATRestriction` deny) |

The test table (`failOpenScenarios`) is the source of truth for what is covered; the
counts under "Coverage on main" are a snapshot at the commit that added them.

## Dependency boundaries

- **Storage** (`storage.Storage`): every method call, reads and writes, including calls
  made inside `WithTransaction`. Faulted through `internal/faultstorage.FaultyStorage`,
  which already implements every interface method explicitly (a new method that is not
  wrapped is a build failure, INV-FAULTSTORAGE-01) and counts calls across the
  transaction boundary.
- **External target** (the dynamic-secret engine behind `RevokeLease`): faulted through
  the existing `dynamictest.FakeEngine.FailRevoke` knob, as one extra fault point.
- **Cache**: the auth cache lives in `server/middleware`; its decision is delegated to
  the core functions above (`SessionCacheHitLiveness`, `CurrentPATRestriction`), and
  those are what the oracle faults. The middleware's own handling of their errors is
  not in scope here.
- **Clock**: `KeyorixCore.now` returns a time, never an error, so there is no failure
  to inject. Clock regression is covered by the existing clock-regression tests and is
  not part of this oracle.

## Injection model

A fault point is a pair (operation K, call N): the N-th call (1-indexed, counted
across the whole decision, transactions included) of storage method K, or one of the
external fault points above.

For each scenario (one decision function plus a fixture that puts it in a known state):

1. Build a fresh world from the existing fixtures (`newBootstrappedCore`,
   `newMFATestCore`, `newDynamicTestCore`) with the storage behind a pass-through
   `FaultyStorage`.
2. Baseline: run the decision once with nothing armed and record its call log. The
   baseline verdict must be the one the scenario declares (allow or deny); otherwise
   the scenario is broken and the oracle fails, so a fixture that stops reaching the
   decision cannot pass vacuously.
3. The call log gives the fault points: one per recorded call. A scenario declares a
   bound M; a baseline with more than M points fails instead of being truncated.
4. For every fault point and every fault kind (`KindError`, `KindPanic`): build a
   fresh world, arm exactly that one fault, run the decision, and require that the
   fault fired (a point that does not fire is a harness error, not a pass).

`internal/faultstorage.EnumerateFaultPoints` implements steps 2 to 4 generically; the
decision table and the properties live next to the functions, in
`internal/core/failopen_oracle_test.go`.

The fuzz wrapper (`FuzzFailOpenOracle`) chooses the scenario, a short sequence of
unfaulted warm-up operations from the scenario's catalogue (repeated attempts, a
validation before the decision, and so on), the fault point by index (modulo the
number of points the baseline found, so never more than M), and the fault kind. It
injects one deterministic error by index, never random errors.

## Properties

For every scenario and every fired fault point:

- **P1, no fail-open.** The outcome is deny or error, never allow. A panic counts as
  an error (the request fails). For an allow-baseline scenario, a call that is
  genuinely best-effort may still let the decision allow; such a call is declared per
  scenario with its reason (`bestEffort`), and is the only exception.
- **P2, a fault is not a verdict.** For an allow-baseline scenario (the credential is
  correct, the session is live), a fault at a call the decision needs must come back as
  an error, not as a definitive deny. Otherwise the caller records a negative verdict
  the user never earned: a wrong-code count toward the lockout (#2398), a token
  "proved" invalid and cached as such, a row reported "not found" while it exists.
  A call whose failure the decision answers as a deny on purpose (a matched MFA code
  whose anti-replay write fails is counted like a wrong one, #2888; a failed group
  lookup counts as "no group share", because the share term only adds access) is
  declared per scenario with its reason (`denyByDesign`). That exempts it from P2
  only, never from P1.
- **P3, revocation never reports success when a step failed.** For a revocation
  scenario, a reported success under a fault is accepted only if the effect in the
  table above holds when read back through the unfaulted storage. Asserting the effect,
  not the return value, is what keeps a by-design best-effort step (an owed audit row)
  apart from a swallowed failure.

A finding the oracle reports on `main` that is not fixed in the same change is listed
as a known-open entry (one file per entry, citing its issue), so the oracle stays green
and the entry goes red, via `guardrules.KnownFindingClosed`, once the fix lands.

## Historical check

The harness was copied, unchanged except for API drift, onto the parent of three
past fixes in this class and onto each fix commit. Each parent fails the oracle, and
each fix passes the family it touches:

| Fix | Parent | Fails at the parent | Adaptations |
|-----|--------|---------------------|-------------|
| #2398 `ad1abe042` | `4d860a39e` | `VerifyMFACredentials/correct-code`, P2 at `GetMFASecret#1` and `MarkTOTPStepUsed#1` ("invalid code") | 3-value `VerifyMFACredentials`; no `guardrules.KnownFindingClosed` (plain `Errorf`); step-up scenarios dropped (API absent) |
| #2912 `187642a0a` | `fda670933` | `VerifyMFACredentials/correct-code`, P2 at `ConsumeMFAChallenge#1` ("invalid or expired challenge") | 4-value `VerifyMFACredentials`; as above |
| #2410 `570ce1853` | `bf112702b` | `RevokeLease` and `RevokeLeasesForConfig`, P3 at every `LogAuditEvent` call (success reported, no audit row) | no `PendingAuditEvent` table, so only written rows count; session/PAT revocation scenarios dropped |

At `ad1abe042` the `ConsumeMFAChallenge#1` trial still fails; #2912 closes it. All
three families pass on `main`.

## Coverage on main

30 scenarios over 15 decision functions; every baseline call point is faulted with
both kinds (error, panic), plus the scenario's external points. No trial fails.

| Function | Scenarios | Storage fault points | External | Trials |
|----------|-----------|----------------------|----------|--------|
| AccountStillUsable | 1 | 1 | 0 | 2 |
| CheckSecretPermission | 4 (owner, acl-grant, group-share, no-grant) | 2 + 6 + 4 + 6 | 0 | 36 |
| CurrentPATRestriction | 3 | 1 + 1 + 1 | 0 | 6 |
| HasActiveMFAStepUp | 2 | 1 + 1 | 0 | 4 |
| Logout | 1 | 2 | 0 | 4 |
| RevokeLease | 1 | 8 | 1 (engine revoke) | 17 |
| RevokeLeasesForConfig | 1 | 19 | 1 (engine revoke) | 39 |
| RevokeOwnPAT | 1 | 8 | 0 | 16 |
| RevokeUserSessions | 1 | 10 | 0 | 20 |
| SessionCacheHitLiveness | 3 | 1 + 1 + 1 | 0 | 6 |
| ValidatePATToken | 3 | 3 + 1 + 2 | 0 | 12 |
| ValidateSessionToken | 2 | 3 + 2 | 0 | 10 |
| VerifyMFACredentials | 3 | 4 + 4 + 2 | 0 | 20 |
| VerifyMFAStepUp | 2 | 6 + 3 | 0 | 18 |
| VerifyPasswordCredentials | 2 | 1 + 1 | 0 | 4 |
| **Total** | **30** | **106** | **2** | **214** |

The counts are printed by `TestFailOpenOracle` (`fail-open coverage:` lines), so a
change that adds or removes a dependency call shows up in the test log.

## What this does not cover

- Concurrency: one fault per run, one goroutine.
- More than one fault per run (a storm), and faults in the warm-up operations.
- Handler-level decisions that do not go through these core functions (the login and
  MFA handlers' own completion logic, which `server/faultops` drives end to end).
- Access-request and approval decisions: their fixtures need a requester and an
  approver, which the scenario helpers do not build yet.
- Dynamic-secret issuance: not a grant decision of its own; the permission check its
  callers make first is `CheckSecretPermission`, which is covered.
- The HTTP auth cache itself (what the middleware does with a cache-hit verdict); the
  oracle covers the core liveness check it calls, not the cache.
- Clock and encryption faults: only storage calls and the declared external points
  are injected.
