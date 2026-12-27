# Threat Model: Rate limits and login lockout

> Part of [`docs/security/threat-models/`](README.md). Narrows
> [`../threat-model.md`](../threat-model.md) to the controls that bound
> credential guessing and request volume: the per-IP login budget, the
> per-account lockout, the failed-token and static-secret budgets, the
> per-principal API limiters, and how each behaves when its storage fails.
> This document describes `main` as it is; the HTTP limiter code is owned
> by another session (HARDEN-HTTP-1) and this document does not propose
> changes to it. How a credential is verified is in
> [authentication.md](authentication.md).
>
> **Read the residual risk first:** the *login* budget and the *account
> lockout* are stored in the database and hold across replicas. Every other
> limiter in this list is **in memory and per replica**: its effective
> cluster-wide limit is the configured limit times the number of replicas,
> it resets on restart. The per-principal API limiters are **on by
> default** (50 requests/s, burst 100 on HTTP; 25 requests/s, burst 50 on
> gRPC) and cover authenticated requests only; they can be switched off
> with `enabled: false` (RL-4).
>
> Evidence cells name a function or file and the test that proves it. A
> mitigation with no proving test on `main` is written as a **GAP**.
> `TestThreatModelEvidence_CitedFilesAndTestsExist` (`internal/threatmodelcheck`)
> checks that every cited path and `Test` function exists; it does not
> check that the test proves the mitigation.

## 1. System context

```mermaid
flowchart TB
    CLIENT["Client\n(source IP resolved by ClientIP:\ntrusted proxies only)"]

    subgraph DBBacked["Database-backed (cluster-wide)"]
        IPB["Per-IP budgets in login_attempts\nlogin 10/15m, password reset 5/15m,\nSSO begin 20/15m"]
        ACC["Per-account lockout on the user row\n5 failures/15m, cooldown 1m doubling to 1h"]
    end

    FALL["In-memory fallback\nsame limit/window, per process,\nused only when storage fails;\naudited + metric + health flag"]

    subgraph InMem["In memory, per replica"]
        TOK["Failed token auth per IP\n(PAT / machine / session; gRPC mirror;\nSCIM token) burst 10, 1/s"]
        FB["FailureBudget per IP\n/system/init, /metrics"]
        PRL["PrincipalRateLimit (HTTP) and\ngRPC interceptors, per user/machine id\nON BY DEFAULT, authenticated API only"]
    end

    CLEAR["Clearing: online UnlockUser (users.write),\noffline keyorix-server admin clear-login-lockout"]

    CLIENT --> IPB --> ACC
    IPB -. storage error .-> FALL
    ACC -. storage error .-> FALL
    CLIENT --> TOK
    CLIENT --> FB
    CLIENT --> PRL
    CLEAR -. resets .-> IPB
    CLEAR -. resets .-> ACC
```

## 2. Trust boundaries

| Boundary | What crosses it | Enforcement |
|---|---|---|
| Network → server | Source address of an unauthenticated request | `ClientIP` honours `X-Forwarded-For` / `X-Real-IP` only from a configured trusted proxy; otherwise the TCP peer |
| Guess → credential check | An attempt that costs the attacker one of N | The budget reservation is the check (reserve, count the others, release and refuse when they spent it), taken before the slow check; account counter updated under a row lock |
| Limiter → its storage | A count that cannot be read or written | Bounded in-memory fallback with the same limit; never fail open, never lock everyone out |
| Operator → lockout state | Lifting a refusal early | Offline command audits first and fails closed; online unlock needs `users.write` |

## 3. Threat table

| ID | STRIDE | Description | Mitigation | Evidence link | Residual risk / GAP |
|---|---|---|---|---|---|
| RL-1 | Spoofing | **Login budget (per IP).** Password, MFA, WebAuthn, refresh and setup-link guessing from one address is unbounded. | Every login-family route spends a slot of the `login` budget (10 failed attempts per 15 minutes per address) stored in `login_attempts`, so the limit holds across replicas. The address is an IPv4 address, an IPv4-mapped IPv6 address counted as its IPv4 address, or an IPv6 address's /64 (one /64 is one budget); IPv6 spellings, a `:port` suffix and a reconnect do not change the key. Since AUTH-BUDGET-EXACT-1 (2026-12-26) the reservation is the check: the handler inserts its attempt first, counts every other attempt of the address, and when those have spent the budget releases its own and answers 429, so at most 10 of a simultaneous burst reach the credential check (before, the count and the insert were two statements and a burst ran 30 to 99 checks). The slot is handed back when a session is delivered. Guard tests fail if an auth route is not classified and budgeted, or if a handler spends a budget without the check. | `internal/core/rate_limit.go` `IsLoginRateLimited`, `AdmitLoginAttempt`, `CanonicalIP`; `internal/core/auth_budget.go` `budgetAdmit`; `TestRateLimit_BlocksAtBudgetAndExpiresWithWindow`; `TestRateLimit_CanonicalizesIPBeforeKeying`; `TestCanonicalIP`; `TestAuthBudgets_IPv6CountsBySlash64`; `TestBudgetAdmit_ConcurrentBurstAdmitsAtMostTheLimit`; `TestLogin_ConcurrentBurst_AtMostTheBudgetOfCredentialChecks`; `TestEveryAuthRoute_IsClassifiedAndBudgeted`; `TestNoHandlerSpendsABudgetUnchecked` | **Strict under a burst:** a simultaneous burst larger than what is left of the budget can be admitted below the limit (each request counts the others' reservations before the refused ones are released); a burst within what is left is admitted in full, and a refused request costs the address nothing. **One /64 is one client:** IPv6 clients that share a /64 (some hosting and mobile networks) share a budget. Per address only: an attacker with many addresses spends a budget per address, and the account lockout (RL-2) is the control for that case. Behind a proxy that is **not** listed in `trusted_proxies`, every client shares the proxy's address and one noisy client can exhaust the budget for all (RL-7). |
| RL-2 | Spoofing | **Account lockout.** Rotating source IPs defeats a per-IP budget; a correct password after the lock trips succeeds; a burst of concurrent guesses races past the counter. | On by default: 5 failures within 15 minutes lock the account for a cooldown that doubles per lockout from 1 minute to a 1 hour cap. State lives on the user row, updated in a transaction over a row-locked read, serialized per account; a correct password is refused while locked; the lock is re-checked immediately before a session is minted (also on failure of the check: fail closed). The counter clears only when the login is delivered, and a denial after the credential matched (a storage fault) costs the same as a wrong credential, so a correct guess is never cheaper. A correct password alone does not clear it when MFA is required. | `internal/core/login_lockout.go` `recordFailedLogin`, `recheckLoginLockFailClosed`, `LoginCompletion`; `TestLoginLockout_LocksAfterMaxAttempts`; `TestLoginLockout_BackoffGrowsAcrossLockouts`; `TestLoginLockout_WindowResetsStaleFailures`; `TestConcurrency_LoginLockout_MixedBurstCorrectPasswordAmongLockedNeverMintsExtra`; `TestLogin_PasswordOnlyDoesNotClearLockoutWhenMFARequired`; `TestClearLoginFailures_HasNoCallerBeforeAFallibleStep`; `TestVerifyMFALogin_FailedCodesFeedAccountLockout` | **Lockout is a denial-of-service lever by design:** anyone who can name an account can keep it locked by failing logins (about one burst per cooldown). The per-IP budget, the exponential cooldown cap and the admin unlock (RL-9) bound it; the only administrator being locked is what `clear-login-lockout` exists for. Lockout applies to password / second-factor logins only; PAT and machine-token guessing is bounded by RL-5. The code spends a dummy bcrypt comparison on the locked and unknown-user paths so their latency matches a wrong password; no test on `main` pins that timing, so it is a code behaviour, not a proven property. |
| RL-3 | Denial of service / spoofing | **A limiter's storage fails** (a database fault, or an attacker able to provoke one): fail-open removes the brute-force backstop, fail-closed locks every user out. | Neither. Every auth budget goes through one limiter (`auth_budget.go`); on a storage error it falls back to a bounded in-memory limiter with the same limit and window (at most 10,000 keys per budget, least recently used evicted), counts the stored and in-memory attempts together, holds the password-reset fallback to half the limit, divides each fallback limit by the configured replica count, caps resets per account, audits each fallback (`auth.rate_limit_error`), increments `keyorix_auth_rate_limit_fallback_total{budget}` and reports `AuthRateLimitDegraded` for the health endpoint. A keyed, once-retried write counts a lost acknowledgement exactly once. | `internal/core/auth_budget.go` `budgetLimited`, `budgetWriteKeyed`; `TestLoginBudgetFallback_StorageDownStillEnforcesTheLimit`; `TestAccountLockout_StateStorageDown_PasswordLoginStillLocks`; `TestAccountLockout_StoredAndFallbackFailuresAreSummed`; `TestAuthBudgetFallback_AuditedAndCountedPerBudget`; `TestAuthBudgetFallback_ReplicaDivisorScalesTheLimit`; `TestLoginBudgetFallback_BoundedUnderManyDistinctIPs`; `TestAuthBudgetStorage_OnlyThroughTheSharedLimiter`; `TestEveryAuthBudget_HoldsWithItsStorageDown` | **While on the fallback the limit is per process.** In an HA deployment each replica enforces its own copy; the effective cluster-wide limit is up to the limit per replica an attacker can reach, unless `security.auth_rate_limit_fallback.replicas` is set. Eviction of the bounded map can drop an account's in-memory lock (pinned by `TestAccountLockoutFallback_LockSurvivesUpToTheKeyBound`). The audit write for the fallback is itself best-effort; the metric exists for the case where it fails. |
| RL-4 | Denial of service | **Per-principal request volume.** One authorized principal hammers the endpoints that walk the whole deployment. | On by default. `config.Load` resolves an absent `server.http.ratelimit` / `server.grpc.ratelimit` block to enabled with HTTP 50 requests/s, burst 100 and gRPC 25 requests/s, burst 50 (`DefaultHTTPRateLimit*`, `DefaultGRPCRateLimit*`, `applyRateLimitDefaults`); a written `requests_per_second` or `burst` that is zero or negative on an enabled limiter is refused at load with a message naming the key and `enabled: false`. HTTP `PrincipalRateLimit` is mounted on the /api/v1 route group right after `Authentication`; the gRPC unary and stream interceptors run right after the auth interceptors. Each applies a token bucket per user id or machine-identity id; stream opens have their own bucket, separate from unary calls. Over budget: HTTP 429 with `Retry-After: 1` (JSON `error: RateLimited`), `keyorix_rate_limit_rejections_total{limiter="principal"}`. The health, readiness, version, status and metrics endpoints sit outside the budget. This is a nuisance backstop, not an authorization control. | `internal/config/config_server.go` `applyRateLimitDefaults`; `server/http/router.go` (`PrincipalRateLimit` in the /api/v1 route group); `server/grpc/server.go`; `server/middleware/rate_limit.go` `PrincipalRateLimit`; `server/grpc/interceptors/rate_limit.go` `GRPCRateLimitInterceptor`; `TestLoad_RateLimitDefaultsOnWhenKeysAbsent`; `TestLoad_RateLimitNonPositiveNumbersFail`; `TestLoad_RateLimitExplicitFalseDisables`; `TestPrincipalRateLimit_DefaultBudgetRejectsAfterBurstThroughRouter`; `TestPrincipalRateLimit_UnlimitedEndpointsThroughRouter`; `TestPrincipalRateLimit_EnforcesPerPrincipalBudget`; `TestPrincipalRateLimit_FallsBackToIPForUnauthenticated`; `TestPrincipalRateLimit_UnauthenticatedFloodDoesNotStarvePrincipalThroughRouter`; `TestGRPCRateLimitInterceptor_DefaultBudgetRejectsAfterBurst`; `TestStreamRateLimitInterceptor_DefaultBudgetRejectsAfterBurst`; `TestGRPCRateLimitInterceptor_EnforcesPerPrincipalBudget`; `TestGRPCRateLimitInterceptor_IPFallbackIgnoresEphemeralPort`; `TestStreamRateLimitInterceptor_IndependentBudgetFromUnary` | **`enabled: false` removes the control:** with `server.http.ratelimit.enabled: false` (or the gRPC twin) that listener has no request-volume budget beyond RL-1 to RL-8; the server logs a notice at start (no test asserts the log line) and the posture report counts `server.insecure_disable_api_ratelimit` as a deviation (`TestCollectInsecureSettingsPosture_EveryPreviouslyExcludedEntryNowCounts`, `TestPostureOrigin_PerListenerEntriesBlameTheWeakSideOnly`); `TestPrincipalRateLimit_ExplicitlyDisabledNeverThrottlesThroughRouter` and `TestGRPCRateLimitInterceptor_DisabledIsNoOp` pin that nothing is throttled. **In memory and per replica:** N replicas allow N times the configured rate and a restart resets every bucket. **One budget per principal id, not per credential or per address:** a user with several tokens shares one bucket, a principal cannot be throttled by someone else's traffic, and an attacker holding many principals (many machine identities) has one budget each. **Authenticated requests only:** a request refused by `Authentication` never reaches the limiter, so unauthenticated and failed-credential traffic is bounded by RL-1, RL-5, RL-6 and RL-8, not by this budget. The source-IP key exists only for the rare unauthenticated request that reaches the middleware. |
| RL-5 | Spoofing | **Failed token authentication.** PAT, machine-token, session and SCIM-token guessing floods the auth path without bound (the per-principal limiters only run after authentication succeeds). | A per-address budget on *failed* token authentications (burst 10, refilling at 1 per second) in the HTTP auth middleware and, as an independent copy, in the gRPC auth path; the SCIM token middleware records its failures against the same HTTP limiter and answers 429 with `Retry-After`. Since AUTH-BUDGET-EXACT-1 (2026-12-26) the budget is asked **before** the token store lookup on a cache miss: every lookup reserves one token, and an address with none left gets 429 / `ResourceExhausted` with no database work (before, every wrong token cost a lookup and the budget only chose the status code). The reservation is the check, so a simultaneous burst from a fresh or refilled address reaches the store at most as often as the tokens left allow, and a lookup that did not fail hands its token back. Keyed like RL-1 (IPv6 by /64, IPv4-mapped as IPv4); each map holds at most 100,000 addresses, least recently used evicted first. | `internal/addrbudget/addrbudget.go` `FailureLimiter`, `Key`; `server/middleware/auth.go` `handleAuthRequest`; `server/grpc/interceptors/auth.go` `authenticateRequest`; `TestHandleAuthRequest_SpentFailureBudgetSkipsStoreLookup`; `TestAuthInterceptor_SpentFailureBudgetSkipsStoreLookup`; `TestHandleAuthRequest_FreshAddressConcurrentBurstBoundedLookups`; `TestAuthInterceptor_FreshAddressConcurrentBurstBoundedLookups`; `TestFailureLimiter_FreshAddressConcurrentBurstBounded`; `TestTokenAuthFailureBudget_OneSlash64IsOneBudget`; `TestGRPCTokenAuthFailureBudget_OneSlash64IsOneBudget`; `TestFailureLimiter_HardCapEvictsLeastRecentlyUsed`; `TestFailureLimiter_SpentAddressAdmitsOnlyPaidLookups`; `TestIPFailureLimiter_StillEnforcesBudget`; `TestSCIMToken_ThrottlesRepeatedFailures` | **In memory and per replica**, like RL-4. **Concurrency, stated cost:** more than 10 simultaneous uncached lookups from one address or /64 get 429 until the ones in flight hand their tokens back; cached tokens are unaffected. **Shared address, stated cost:** a legitimate client behind the same address or /64 as an attacker who keeps the budget spent waits for a refilled token (up to about a second) or gets 429 on each token that is not cached; a token it has already used successfully is cached and served without asking the budget. Eviction at the cap returns an address's budget early, never takes one away. |
| RL-6 | Spoofing | **Static-secret routes.** The bootstrap token (`POST /system/init`) and the metrics token (`GET /metrics`) have no account to lock out and can be guessed. | `FailureBudget` per client IP: a response with a failure status spends a unit (bootstrap: 5, refilling every 30 s; metrics: 10, every 6 s); successful responses cost nothing; the unit is reserved before the handler runs and given back on success, so a concurrent burst cannot run the check past the budget. | `server/middleware/failure_budget.go` `FailureBudget`; `server/http/failure_budgets.go`; `TestFailureBudget_RefusesAfterBurstOfFailures`; `TestFailureBudget_SuccessesCostNothing`; `TestFailureBudget_ConcurrentBurstBoundedByBudget` | In memory and per replica. A guessable operator-pinned bootstrap token is still guessable at the refill rate across replicas. |
| RL-7 | Spoofing | **A forged source address** lets an attacker choose their own per-IP bucket, or a shared proxy address collapses all clients into one. | `ClientIP` replaces trust-everything middleware: forwarding headers are read only when the TCP peer is in `server.http.trusted_proxies`; the chain is walked from the right to the first untrusted hop; with no trusted proxy configured the TCP peer is always used. | `server/middleware/client_ip.go` `ClientIP`; `TestClientIP_IgnoresHeaderWhenNoTrustedProxies`; `TestClientIP_IgnoresHeaderWhenPeerNotTrusted`; `TestClientIP_StopsAtFirstUntrustedHopFromRight`; `TestClientIP_HonorsHeaderFromTrustedProxy` | A deployment behind a load balancer that does not list it in `trusted_proxies` rate-limits the balancer, not the clients; a listed proxy that appends rather than overwrites headers is handled, one that is itself compromised is not. |
| RL-8 | Denial of service | Unauthenticated flooding of password-reset and SSO / SAML begin requests (mail-bombing, unbounded state rows). | Separate DB-backed per-address budgets (keyed like RL-1) in the same table under their own key prefixes (password reset 5 per 15 minutes, SSO begin 20 per 15 minutes), spent through the same reservation-is-the-check admit as RL-1, so a simultaneous burst gets at most the limit through; the reset request is recorded on every call so the response does not reveal whether the address exists. | `internal/core/rate_limit.go` `IsPasswordResetRateLimited`, `IsSSOBeginRateLimited`, `AdmitPasswordResetAttempt`, `AdmitSSOBeginAttempt`; `TestRateLimit_SSOBegin_BlocksAtBudgetAndExpiresWithWindow`; `TestRateLimit_SSOBegin_SharesLoginAttemptTableButOwnBudget`; `TestPasswordResetBudget_HealthyKeepsTheFullLimit`; `TestPasswordResetAndSSOBegin_ConcurrentBurst_AtMostTheBudget` | Per address only; the per-account reset cap applies while the per-IP budget is on its fallback. |
| RL-9 | Repudiation / elevation of privilege | **Lockout clear audit.** A brute-force refusal is lifted early with no record of who did it or why. | The offline `keyorix-server admin clear-login-lockout` (host access) audits first and clears nothing if the audit write fails, then records `admin.login_lockout_clear_failed` if the clear fails after the intent was recorded; it validates both inputs before changing either. An automatic lock writes `account.locked` only after its transaction commits. | `server/admin/login_lockout.go` `performClearLoginLockout`; `TestClearLoginLockout_ClearsTheIPBudgetAndIsAudited`; `TestClearLoginLockout_ClearsTheAccountLockoutAndIsAudited`; `TestClearLoginLockout_AuditWriteFailureClearsNothing`; `TestClearLoginLockout_ClearFailureIsAuditedAsFailed`; `TestClearLoginLockout_RejectsBadInputBeforeChangingAnything` | **GAP #3428 (design decision, low):** the online `UnlockUser` (`POST /users/{id}/unlock`, `users.write`) clears the lockout first and writes `account.unlocked` afterwards through the best-effort audit writer, so a failed audit write leaves the lockout lifted with no record; `TestLoginLockout_UnlockUserClearsState` checks the state change, nothing asserts the audit under failure. It is also deliberately not ceiling-gated (documented in the code): a `users.write` holder can unlock a higher-privileged account, which grants no new access. |
| RL-10 | Tampering | The limiter table is wiped or poisoned (prune with an unbounded cutoff, a forged future timestamp that no sweep can ever remove). | `PruneLoginAttempts` clamps the cutoff to no later than `now - window` and audits the actor, count and cutoff whenever it removes rows; the relay path rejects a key that is not an IP (optionally with a known prefix) and a timestamp in the future. | `internal/core/rate_limit.go` `PruneLoginAttempts`; `TestPruneLoginAttempts_ClampsFutureBeforeToWindow`; `TestPruneLoginAttempts_AuditsActorRowCountAndCutoff`; `TestPruneLoginAttempts_NarrowerBeforeIsHonored` | None identified for the prune. |

## 4. Residual risks specific to this component

- **Most limiters are in memory and per replica.** Only the login /
  password-reset / SSO-begin budgets and the account lockout are shared
  through the database. The failed-token budgets (HTTP, gRPC, SCIM), the
  static-secret budgets and the per-principal limiters each keep their own
  state in each process: with N replicas the real limit is up to N times
  the configured one, and a restart or a rolling update resets it. Treat
  them as a nuisance backstop against a single noisy client, not as a
  cluster-wide guarantee. Put a rate limit at the load balancer for that.
- **The per-principal API limiters are on by default but switchable
  (RL-4).** An install that sets `ratelimit.enabled: false` on a listener
  has no per-principal request-volume control there. With them on, the
  budget is one bucket per user or machine id, per replica, and covers
  authenticated requests only; unauthenticated paths rely on the per-IP
  budgets (RL-1, RL-5, RL-6, RL-8).
- **During a database fault the login budget is per process too** (RL-3).
- **Lockout can be turned against a named account (RL-2).** That is the
  accepted price of binding the control to the account instead of the
  address.
- **Per-IP controls assume a correct `trusted_proxies` (RL-7).** They are
  per address: an IPv4 address, or an IPv6 /64 (AUTH-BUDGET-EXACT-1,
  2026-12-26). `RecordLoginAttemptRelay`, which has no production caller,
  stores an IPv6 address under its /64 too, the key the budgets read.
- **The server does not limit connections.** The budgets count requests;
  the number of connections per client is for the load balancer and the
  file-descriptor limit (see
  [`../production-hardening-matrix.d/timeouts.md`](../production-hardening-matrix.d/timeouts.md)).
- System-wide residuals (the authentication cache window) are in
  [authentication.md](authentication.md); replica-clock behaviour is in
  [ha-consistency.md](ha-consistency.md).
