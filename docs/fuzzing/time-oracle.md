# Virtual-time oracle for time-bound decisions

ORACLE-TIME-1. A time-bound decision is a yes/no answer that depends on how much
time has passed since a creation step: a token or session that has expired, a lease
that can still be renewed, a lockout that has not yet ended, a retry wait that has not
yet run out, a cached answer still inside its TTL. Each has an exact edge (is the
instant of expiry itself valid?) and each can be wrong in the same few ways. This page
inventories those decisions, says which can be driven by virtual time today, and
documents the helper that checks them: `internal/fuzzutil/timeoracle`.

It builds on [synctest-inventory.md](synctest-inventory.md) (components that can run in
a `testing/synctest` bubble) and does not repeat its rows. That page is organised by
component; this one by decision.

## The helper

A decision is described once as a `Rule`: the window of time after its creation step in
which it authorises, with each end open or closed as the decision defines it
(`To < 0` = no upper end). The durations come from the documented setting, not from
the constant in the code under test. A `Subject` binds a real decision to a rule:
`Create` performs the creation step against an injected `Clock`, and returns the
function that asks the decision at the clock's current reading.

| Driver | What it does |
|---|---|
| `Boundaries` | Fresh subject per probe; asks at 0 and at one tick before, at, and one tick after every edge. |
| `Schedule` | One subject through `Advance` (real time passes), `Jump` (the wall clock moves, real time does not) and `Probe` steps. A rule that is not `JumpSafe` must match the wall clock exactly. A `JumpSafe` rule must match the wall clock as a never-decreasing reading: once observed past its end it stays refused after the wall clock is stepped back. |
| `RandomSteps` | Deterministic schedules from a seed, mixing forward advances, forward and backward jumps, with the rule's own edges in the step table. |
| `IssuedExpiry` | The creation step: a credential issued for at most a lifetime must carry an expiry after the instant of issue and within that lifetime, or the issue must fail. |
| `Subject.Isolate` | Wraps each probe in a `synctest` bubble, so a decision that waits on real timers lands on the exact nanosecond. |

The helper reads no clock itself and is test-only (it imports `testing`). Its own unit
tests (`timeoracle_test.go`) plant a wrong boundary (an end that is one tick late, a
window one tick short, a decision that never expires, a lockout released one tick early,
a not-before that is ignored, a cache served past its TTL, a decision that revives after
a backward step) and require each to be reported at the probe where it goes wrong.

## Decisions wired in this PR

Tests: `internal/core/time_oracle_test.go`, `internal/oidcverify/time_oracle_test.go`,
`internal/k8ssync/time_oracle_test.go`, `internal/dynamic/time_oracle_test.go`.

| Decision | Kind | Window (source) | Edge checked | Drivers |
|---|---|---|---|---|
| Session access token | expiry | 24h default (`defaultSessionAccessTTL`, `SetSessionTTLs`) | instant of expiry is still valid; never revived by a backward step | Boundaries, Schedule (JumpSafe) |
| Personal access token | expiry | `expires_at` given at creation | same | Boundaries, Schedule (JumpSafe) |
| Dynamic-secret lease renewal | lease TTL | the lease's TTL | refused at creation (nothing to extend) and at expiry; accepted strictly inside | Boundaries, scripted rollback |
| Login fallback limiter | lockout | `LoginMaxAttempts` 10 per `LoginWindow` 15m | an attempt at T still counts at T+window, is gone one tick later | Boundaries (real reservation path), Schedule (read path, forward steps only) |
| Password-reset fallback limiter | lockout | `PasswordResetMaxAttempts` per `PasswordResetWindow` 15m, halved on the fallback | same | same |
| Federated token not-before / expiry | not-yet + expiry | claims `nbf`, `exp`, 60 s clock-skew leeway | accepted from nbf-60s up to, not including, exp+60s | Boundaries, Schedule (JumpSafe) |
| Retry wait after HTTP 429 | backoff | `Retry-After` clamped to 100 ms..30 s | retry not sent at wait-1ns, sent at wait (cap and floor cases) | Boundaries in a synctest bubble |
| Issued credential expiry (Kubernetes token) | issue | requested lifetime | missing, null, empty, malformed, numeric, past, or beyond-lifetime expiry in the API reply must fail the issue | IssuedExpiry |

## Decisions that cannot be driven yet, or are not wired here

| Decision | Time source | Duration | Why not driven in this PR |
|---|---|---|---|
| Positive and negative auth cache (`server/middleware/auth.go`) | `time.Now` | `validTokenTTL` 30s / `invalidTokenTTL` 10s | Middleware read path is being changed by another running session; wire it after that lands (`Boundaries` fits: Kind `cache`, To 30s). |
| Per-principal rate limiter idle expiry | `time.Now` | `principalLimiterIdleTTL` 10m | Same area. |
| Secret metadata and permission caches, ceiling cache (`authz.go`) | `c.now()` | `ceilingCacheTTL` 60s | Read-path permission lookups are owned by another running session. |
| Login, MFA, WebAuthn challenges, setup session, step-up window, impersonation | `c.now()` | `mfaChallengeTTL` 5m, `webauthnSessionTTL` 5m, `SetupSessionTTL` 15m, `defaultMFAStepUpWindow` 15m, `impersonationSessionTTL` 1h | The handlers are owned by another running session. The clock seam exists (`c.now()`), so these are wireable as `Boundaries` once it is free. |
| SSO state, MFA reset, setup token, break-glass TTL and review window | `c.now()` | `ssoStateTTL` 10m, `MFAResetRequestTTL` 24h, `DefaultSetupTokenTTL` 24h, `defaultBreakGlassTTL` 4h / review 72h | Wireable with the existing seam; not included to keep this PR to a reviewable size (see remainder). |
| OIDC JWKS cache | `time.Now` | `jwksCacheTTL` 1h, `jwksStaleGrace` 10m | The cache has no injected clock, so only a synctest bubble could drive it; a bubble needs the fetch stubbed first. |
| Kubernetes token expiry after issue | `time.Now` in the engine | requested lifetime | The engine computes nothing after issue; only the creation step is checkable (`IssuedExpiry`), not edge probes. |
| Replay windows (nonce, SAML, bundle verification) | mixed | per verifier | Replay is modelled by the rule kind `replay`; no replay decision is wired here. |
| Database-side time (`NOW()`, mtimes) | outside the process | n/a | Not reachable by any in-process clock. |

## Limits of the oracle, stated

- The oracle checks a decision against the window it is given. A window restated from
  the same constant the code reads would agree with a wrong constant; take the window
  from the documented setting.
- `Schedule` needs a decision that can be read without changing it. Renewal changes
  the lease, so it is probed at its edges on a fresh subject each time, and has one
  scripted schedule.
- A limiter that counts attempts by wall time and keeps no watermark is held to forward
  steps only (`WithoutBackwardJumps`, stated next to its wiring). A backward step shortens
  nothing there, and the rule makes no promise about it.
- No fuzz target is added here: the schedules are fixed-seed. Fuzz wiring would need a
  `scripts/fuzzing/targets.d/` declaration and is listed as remaining work.
