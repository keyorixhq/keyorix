# Time-dependent in-memory components: synctest inventory

SYNCTEST-HARNESS-1. This lists every component whose behaviour depends on time and
that could be driven by a virtual-time fuzz harness (`testing/synctest`, see
[synctest-virtual-time.md](synctest-virtual-time.md)). It answers four questions per
component: where the code and its clock are, whether it can run in a bubble with no
real I/O, how much a harness would be worth, and whether it needs a clock seam first.

How to read the columns:

- **Clock seam.** How the component reads time today. A component that calls
  `time.Now`, `time.Sleep`, `time.NewTimer`, `time.AfterFunc` or
  `context.WithTimeout` directly, or holds a `now func() time.Time` field defaulting
  to `time.Now`, needs **no seam** inside a bubble: the bubble fakes all of those.
  A seam is needed only when time comes from outside the process (the database's
  `NOW()`, file mtimes) or when the timer lives in a goroutine started outside the
  bubble (for example at package init).
- **Bubble without real I/O.** "yes" means the component can be built inside a
  bubble with in-memory doubles only. "storage double" means it needs a
  `storage.Storage`. The in-memory storagetest kit (`internal/core/storage/storagetest`)
  provides one, so the bubble is possible, but the harness is larger. "no" means it
  blocks on a database, a file or a socket. Those block non-durably, so virtual time
  stops while they are in flight.
- **Value.** high = a security or correctness promise depends on a time boundary and
  today's tests either do not hit it to the tick or only assert one direction.
  medium = a real boundary with decent existing coverage. low = little time logic,
  or already pure and fully covered by table tests.

| # | Component | Code path | Clock seam today | Bubble without real I/O | Value | Seam needed | Harness |
|---|---|---|---|---|---|---|---|
| 1 | OIDC token expiry / iat / nbf / max age | `internal/oidcverify/oidc.go` `VerifyWithExpiry` | `now` field, default `time.Now`; `SetClockForTesting` | yes (static key resolver) | high: credential acceptance; the non-bubble control `FuzzOIDCVerifierClaims` asserts only the reject direction | no | **`FuzzOIDCExpirySchedule`** (this PR) |
| 2 | OIDC JWKS cache refresh | `internal/oidcverify/oidc_jwks.go` | `time.Now` direct | yes, with an in-process `RoundTripper` | medium | no | proposed |
| 3 | Last-used coalescer: 30 s timer, 20 s flush timeout, 1-60 s backoff, Stop latch | `internal/core/last_used_coalescer.go` | `clock` field, default `time.Now`; `time.AfterFunc`; `context.WithTimeout` | yes (`write` / `writeBatch` doubles) | high: `INV-CORE-last-used-stop-latches-shut`, staleness bound, cap | no | **`FuzzLastUsedCoalescerSchedule`** (this PR) |
| 4 | Kubernetes sync 429 backoff | `internal/k8ssync/backoff.go` `doWithBackoff` (duplicate: `operator/internal/keyorix/backoff.go`, separate module) | `time.Now`, `time.NewTimer`, ctx deadline; `sleep` parameter | yes (fake `RoundTripper`) | medium: bounded retries, no retry of writes, deadline | no | **`FuzzDoWithBackoffSchedule`** (this PR); the operator copy can reuse it verbatim |
| 5 | Kubernetes sync loop cadence | `internal/k8ssync/runner.go` (`time.NewTimer(nextDelay(...))`) | `time.NewTimer`; `randFloat` parameter | yes, with an in-memory executor | medium | no | proposed |
| 6 | Login brute-force fallback limiter (rate limit and lockout when storage fails) | `internal/core/auth_budget.go` `authFallbackLimiter` | explicit `now` argument on every method | yes (pure, no storage) | high: the existing `FuzzFallbackLimiterBounded` holds `now` fixed and states it does not check window pruning | no | **recommended next** |
| 7 | Login rate limit, cluster-wide window | `internal/core/rate_limit.go` | `c.now` (`SetClockForTesting`) | storage double | medium | no | proposed |
| 8 | Account lockout window / locked-until | `internal/core/login_lockout.go` (`recordFailedLoginTx`) | `c.now` | storage double | high | no | proposed (the login handlers are owned by FIX-3277; the harness would drive core only) |
| 9 | Session timeouts: access TTL, absolute ceiling, impersonation 1 h, setup 15 m | `internal/core/service.go` `SetSessionTTLs`, `account_setup.go` `SetupSessionTTL`, `account_sessions.go` | `c.now` | storage double | medium | no | proposed |
| 10 | PAT expiry | `internal/core/pat.go` | `c.now` | storage double | medium: `pat_validate_lifecycle_fuzz_test.go` already covers it with a fixed clock | no | low priority |
| 11 | JIT access and break-glass expiry, overdue detection | `internal/core/jit_access.go`, `internal/core/break_glass.go` | `c.now` | storage double; the expiry schedulers in `server/scheduler_run.go` need a database | medium | no (core); the scheduler loop would need a storage seam | proposed (core part only) |
| 12 | Approval / request TTLs | storage-backed request rows, expired by the schedulers in `server/scheduler_run.go` | `c.now` plus database time | no (ticker + database) | medium | yes: the scheduler takes its time from the database | not now |
| 13 | Secret-read denial aggregation windows | `internal/core/secret_read_denial.go` | `time.Now` and `time.AfterFunc` direct | yes (in memory, emits through a hook) | medium-high | no inside a bubble (outside one it would need a seam) | proposed |
| 14 | MFA upgrade grace | `internal/core/mfa_upgrade_grace.go` | injected `wallNow` / `elapsed` via `installMFAUpgradeGrace` | yes | medium | no | proposed (MFA handlers are owned by FIX-3277) |
| 15 | HTTP and gRPC rate-limit middleware | `server/middleware/rate_limit.go`, `server/grpc/interceptors/rate_limit.go` | `time.Now` direct | yes | high | no | inventory only: owned by HARDEN-HTTP-1 |
| 16 | Failure-budget middleware | `server/middleware/failure_budget.go` | `time.Now` | yes | medium | no | inventory only: middleware owned by another session |
| 17 | Secret metadata cache TTL | `internal/storage/store/secret_metadata_cache.go` | `now` field | yes | medium | no | inventory only: read path owned by OPT-READPATH-2 |
| 18 | Credential rotation commit-before-delete (#5617) | `internal/rotation/awsiam.go` `GenerateUpstreamCommit`, `internal/rotation/contain.go` | not time-driven | n/a | high, but the defect class is ordering, not time (`INV-ROTATION-commit-before-delete`) | n/a | not a synctest target: an operation-order schedule harness fits it better |
| 19 | DEK epoch poll and fence wait | `internal/encryption/dek_epoch.go` | `time.NewTicker`, `time.Sleep` | no (database) | medium | yes (storage) | not now |
| 20 | Sole-writer poller | `internal/solewriter/poller.go` | ticker | no (database) | low | yes | not now |
| 21 | Pinned config lock watch | `internal/config/pinned_lock_watch.go` | ticker | no (files) | low | yes | not now |
| 22 | SIEM spool flush / retry | `internal/audit/siem/spool.go` | timers | no (files) | medium | yes | not now (audit path near OPT-AUDIT-RT-1) |
| 23 | Server guard | `internal/serverguard/serverguard.go` | `time.NewTicker` | no (system probes) | low | yes | not now |
| 24 | SQLite write gate | `internal/storage/sqlite_write_gate.go` | timers | no (database) | low | yes | not now |
| 25 | ACME certificate cache renewal | `internal/acmecert/cache.go`, `source.go` | `now` field | yes for the decision; no for issuance | medium-low | no | not now |
| 26 | Private CA rotation and reload | `internal/privateca/rotate.go`, `source.go` (ticker) | `now` field, `time.NewTicker` | yes for the decision; reload reads files | medium | no | not now |
| 27 | Licence validity | `pkg/licenseverify/licenseverify.go` | `now` field | yes (pure) | low: pure, table tests reach every boundary | no | no |
| 28 | Trust `valid_until` | `pkg/trust/valid_until.go` | time argument | yes (pure) | low | no | no |
| 29 | Kubernetes sync health window | `internal/k8ssync/health.go` | `now` field | yes | low | no | no |
| 30 | Proxy peer filter refresh | `server/proxy_peer_filter.go` | `now` field | yes | low | no | no |
| 31 | Recovery-key ceremony idle timeout | `server/admin/recovery_key_ceremony.go` | `time.NewTimer` | yes for the timer; handler I/O otherwise | low | no | no |

Summary:

- **Harnessed in this PR:** 1, 3, 4. None of them needed a seam.
- **Recommended next:** 6, the fallback limiter. It is pure, it has an explicit `now`,
  it is security-relevant, and its existing fuzzer documents that it does not check
  window pruning. After that, 13 (denial windows) and 5 (sync loop cadence).
- **Need a seam before a bubble helps:** 12, 19, 20, 21, 22, 23 and 24. Each one
  takes time from, or blocks on, a database, a file or the OS. No seam is proposed
  in this PR. The cheapest one would be a storage double for the scheduler loop (12).
- **Not a time problem:** 18 (#5617) is an ordering invariant.
