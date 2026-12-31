# ADR-137: Password hashing (as built)

**Status:** Proposed. Part A describes the code on main as built. Decided 2026-12-25 (Andrei, FABLE-INFOSEC-ASBUILT-1): password hashing stays bcrypt at cost 12, recorded as built; Argon2id is decided later, together with the concurrency limit (open decisions 3 and 5). Nothing is decided and not built yet. The other open points are listed under "Open decisions" and are not decided here.
**Date:** 2026-12-24, updated 2026-12-31
**Related:** ADR-135 (session lifecycle), `internal/kdfmeter/kdfmeter.go`, `internal/core/bcrypt_cost.go`, `internal/core/rules/password_policy.go`, `internal/core/INVARIANTS.md`.

## Context

How Keyorix hashes and checks passwords is written down only in code comments and invariant files: the algorithm, the cost, the ceiling on stored hashes, timing equalisation and password history. Guessing is limited by a per-IP budget and a per-account lockout, not by a limit on hashing work, so those limits and the second factor are recorded here too (A4). This ADR records the code on main and names the test that pins each rule.

"No test found" means no test pins that rule today.

## Decision

### Part A: as built

#### A1. Algorithm and cost

| Rule | Where | Pinned by |
|---|---|---|
| Passwords are hashed with bcrypt (`golang.org/x/crypto/bcrypt`). | `internal/kdfmeter/kdfmeter.go` | `internal/kdfmeter/kdfmeter_test.go:TestBcryptImportedOnlyThroughKDFMeter` |
| Production code reaches bcrypt only through `internal/kdfmeter`. The allowlisted exceptions are `internal/kdfmeter/kdfmeter.go`, `internal/core/bcrypt_cost.go` (it generates the dummy hash) and `scripts/timing-constant-time/main.go`. | `internal/kdfmeter/kdfmeter_test.go` (allowlist) | `internal/kdfmeter/kdfmeter_test.go:TestBcryptImportedOnlyThroughKDFMeter`, `internal/kdfmeter/kdfmeter_test.go:TestBcryptImportGuard_Calibration` |
| The cost is 12. It is a package value set at start, not a configuration key. `SetBcryptCostForTesting` is for tests only. | `bcryptCost` and `PasswordHashCost` in `internal/core/bcrypt_cost.go` | No test found that pins the value 12. |
| Every hash is generated at the live cost: user creation, password change, setup completion, the random password of a SCIM-created user, and the one-time passwords of MFA reset, OTP reissue, `admin recover-admin` and `admin reset-mfa`. | `internal/core/users.go`, `internal/core/account.go`, `internal/core/setup_consume.go`, `internal/core/scim.go`, `internal/core/mfa_reset.go`, `internal/core/reissue_otp.go`, `server/admin/recover_admin_logic.go`, `server/admin/reset_mfa_logic.go` | No test found for the full list of call sites. |
| A stored hash that declares a cost above 16 (`MaxCompareCost`) is refused with `ErrHashCostTooHigh` before any bcrypt work. A malformed hash is passed to bcrypt, which reports its own error. | `CompareHashAndPassword` in `internal/kdfmeter/kdfmeter.go` | `internal/kdfmeter/cost_ceiling_test.go:TestCompareHashAndPassword_RefusesCostAboveCeiling`, `internal/kdfmeter/bcrypt_published_vectors_test.go:TestCompareHashAndPasswordPublishedHashAboveCeiling` |
| A hash is not upgraded on login. A stored hash keeps its cost until the password changes. | (no such path) | No test found. |

#### A2. Timing and enumeration

| Rule | Where | Pinned by |
|---|---|---|
| Login paths that return before the real password check (unknown user, locked account, a lookup that did not complete) spend one dummy bcrypt compare, so an unknown account costs the same KDF work as a known one. | `internal/core/auth.go`, `internal/core/account.go`; `INV-CORE-password-login-timing-equalization` | `internal/core/guards/timing_equalization_guard_test.go:TestTimingEqualization_EveryPreCompareEarlyReturnSpendsDummy`, `internal/core/guards/timing_equalization_guard_test.go:TestTimingEqualization_VerifyPasswordCredentials_DummyBcryptOnPreRealBcryptPaths`, `internal/core/guards/timing_equalization_guard_test.go:TestTimingEqualization_VerifyCurrentPassword_DummyBcryptOnLockedPath` |
| The KDF invocation count is the same for a known and an unknown account. | `INV-CORE-login-kdf-cost-is-existence-balanced` | `internal/core/kdf_enumeration_oracle_fuzz_test.go:FuzzKDFEnumerationOracle`, `internal/core/kdf_enumeration_oracle_fuzz_test.go:TestKDFEnumerationOracle_ParityCheckRedGreen` |
| Authenticated requests that check the caller's password share the per-IP login budget of `/auth/login`. The per-principal budget is off by default. There is no process-wide limit on concurrent bcrypt work. | `admitCredentialCheck` in `server/http/handlers/auth.go` | No test named here pins the absence of a process-wide limit. |

#### A3. Password policy and history

| Rule | Where | Pinned by |
|---|---|---|
| The minimum length defaults to 16. A password with a NUL byte is refused. No maximum length is set by the policy. | `internal/core/rules/password_policy.go` | `internal/core/password_nul_refused_test.go:TestCreateUserAndChangePassword_NULPasswordIsRefused`, `internal/core/password_nul_refused_test.go:TestCompleteSetup_NULPasswordIsRefusedAndTheLinkStaysUsable`, `internal/core/password_nul_refused_test.go:TestBootstrapSystem_NULPasswordIsRefusedAndKeepsTheToken` |
| The vendored bcrypt (`golang.org/x/crypto` v0.60.0) returns `ErrPasswordTooLong` for a password over 72 bytes. Keyorix does not map that error to a policy message. | `go.mod`; hash call sites in A1 | No test found. |
| With history on (`HistoryCount > 0`), a new password is refused if it matches the current hash or one of the last `HistoryCount` stored hashes. Reuse is charged like a wrong password and audited without password material. | `passwordReused` in `internal/core/account.go` | `internal/core/change_password_policy_refusal_test.go:TestChangePassword_HistoryReuseIsChargedLikeAWrongPassword`, `internal/core/change_password_policy_refusal_test.go:TestChangePassword_HistoryReuseIsAuditedWithoutPasswordMaterial`, `internal/core/change_password_policy_refusal_test.go:TestChangePassword_HistoryRuleOffDisclosesNothing`, `internal/core/change_password_policy_refusal_test.go:TestChangePassword_CurrentPasswordResubmittedIsNamedAndFree` |
| The history check is best effort: if the history lookup fails, the change is allowed. | `passwordInHistory` in `internal/core/account.go` | No test found. |

#### A4. Login limits and the second factor

| Rule | Where | Pinned by |
|---|---|---|
| Per-IP budget: 10 failed attempts per 15 minutes per canonical IP. The slot is reserved before the credential check and returned only when a session is delivered, so a concurrent burst cannot run more checks than the budget. Password and code re-checks by a signed-in user (change password, re-authentication) spend the same budget. | `LoginMaxAttempts`, `LoginWindow` in `internal/core/rate_limit.go`; `admitCredentialCheck` in `server/http/handlers/auth.go` | `server/http/handlers/login_rate_limit_reserve_test.go:TestLogin_ConcurrentBurst_RateLimitBoundsCredentialChecks`, `server/http/handlers/login_budget_count_failures_test.go:TestLoginBudget_FailuresStillLockAtTheThreshold`, `server/http/handlers/login_budget_count_failures_test.go:TestLoginBudget_SuccessfulLoginsDoNotConsumeTheBudget`, `server/http/handlers/current_password_budget_test.go:TestChangePassword_WrongPasswordsSpendTheLoginBudget`, `server/http/handlers/reauth_budget_test.go:TestReauthRoutes_WrongCodesSpendTheLoginBudget` |
| Per-account lockout, on by default: 5 failures within 15 minutes lock the account; the cooldown starts at 1 minute and doubles per lockout up to 1 hour. A success resets the counter. The opt-out setting is `insecure_disable_login_lockout`. | `LoginLockoutConfig` in `internal/config/config_security.go` | `internal/core/login_lockout_test.go:TestLoginLockout_LocksAfterMaxAttempts`, `internal/core/login_lockout_test.go:TestLoginLockout_ExpiryThenExponentialBackoff`, `internal/core/login_lockout_test.go:TestLoginLockout_BackoffGrowsAcrossLockouts`, `internal/core/login_lockout_test.go:TestLoginLockout_WindowResetsStaleFailures`, `internal/core/login_lockout_test.go:TestLoginLockout_SuccessResetsCounter` |
| The MFA challenge is consumed before the code is checked, so one challenge allows one code. A wrong TOTP or recovery code counts towards the same account lockout as a wrong password. | `VerifyMFACredentials` (`ConsumeMFAChallenge` first) in `internal/core/mfa.go` | `internal/core/mfa_test.go:TestVerifyMFALogin_FailedCodesFeedAccountLockout` |
| A TOTP code is accepted for the current 30-second step and one step either side. An accepted step is recorded, and the same code is refused afterwards, at login and at re-authentication. | `internal/core/mfa.go` (step window, `MarkTOTPStepUsed`) | `internal/core/totp_window_fuzz_test.go:TestTOTPOracles_RedGreen`, `internal/core/mfa_test.go:TestVerifyMFALogin_RejectsReplayedTOTPCode`, `internal/core/mfa_test.go:TestRequireReauth_TOTPCodeNotReplayable`, `internal/storage/store/store_s3_local2_test.go:TestMFA_MarkTOTPStepUsed` |

### Decided 2026-12-25

- bcrypt at cost 12 stays the password hash (A1). It is recorded as built, not as an interim choice.
- Argon2id (open decision 5) and a limit on concurrent hashing (open decision 3) are one decision, deferred. Both stay open until it is taken.

### Decided, not built yet

None.

## Rejected alternatives

- Calling bcrypt directly from each package: rejected for the single `kdfmeter` seam, so the KDF count can be measured (package comment in `internal/kdfmeter/kdfmeter.go`).
- No ceiling on a stored hash's cost: rejected for `MaxCompareCost = 16`. A stored hash could otherwise make one login spend minutes of CPU (comment on `MaxCompareCost`).
- Argon2id or another memory-hard KDF: not adopted now. On 2026-12-25 Andrei kept bcrypt 12 and deferred Argon2id together with the concurrency limit (open decisions 3 and 5).

## Consequences

- Raising the cost changes only new hashes. Without a rehash-on-login step, old hashes keep their cost until the password changes.
- The cost is not tunable per install.
- Every password check costs about one bcrypt-12 compare, including failed and unknown-account logins. Throughput under login load is bounded by the per-IP budget, not by a hashing limit; many source addresses can run many compares at once.
- A user who picks a password over 72 bytes gets bcrypt's error, not a policy message (open decision 2).

## Open decisions

Not decided by this ADR. Each needs Andrei's decision. Decisions 3 and 5 are tied: they are taken together, as deferred on 2026-12-25.

1. **Upgrade of stored hashes.**
   - Options: (a) none (today); (b) rehash on a successful login when the stored cost is below the current cost.
   - Recommendation: (b), behind the same `kdfmeter` seam, so a later cost change reaches existing users.
2. **Passwords over 72 bytes.**
   - Options: (a) leave bcrypt's error as it is; (b) set a policy maximum of 72 bytes with a clear message; (c) pre-hash before bcrypt.
   - Recommendation: (b). It is the smallest change and keeps the stored format.
3. **Concurrency limit for hashing.**
   - Options: (a) none (today); (b) a process-wide cap on concurrent bcrypt work; (c) turn the per-principal budget on by default.
   - Recommendation: (b), sized from the CPU count, with refusals counted in metrics.
4. **History check when the lookup fails.**
   - Options: (a) allow the change (today); (b) refuse the change.
   - Recommendation: (b) when history is on; the user can retry.
5. **Memory-hard KDF (Argon2id).**
   - Options: (a) stay on bcrypt; (b) plan a migration on top of 1(b).
   - Recommendation: (a) for now; decide again after 1 is built.
