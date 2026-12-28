# ADR-142: What the server answers when it has more work than it can do

**Status:** Proposed (2026-12-28). Direction decided by the owner on 2026-12-25 (decision D2 of the FABLE-INFOSEC-OVERLOAD-1 audit); this ADR records the design. No code implements it yet.
**Date:** 2026-12-28
**Related:** ADR-112 (secure-by-default baseline, key naming), ADR-137 (password hashing, open decision 3: hashing concurrency), ADR-139 (a restricting decision wins a race), [per-principal request budgets](operations/api-rate-limits.md), [timeouts matrix](security/production-hardening-matrix.d/timeouts.md).

## Context

Checked on main at `4c5471e74` (2026-12-28):

- Nothing limits the number of requests a replica works on at once, on REST or gRPC. A search of `server/http/router.go`, `server/middleware`, `server/http_server.go`, `server/grpc/server.go` and `internal/config` finds no in-flight or admission limit. What exists is per caller or per resource: the per-principal budget (`PrincipalRateLimit`, `server/middleware/rate_limit.go:36`, 50/s burst 100 by default; gRPC 25/50), the per-address failed-token budget (reserved before the store lookup since the fix of F2, `server/middleware/auth.go:442-506`), 128 streams per gRPC connection (`server/grpc/server.go:239`), three audit streams per principal (`auditStreamMaxPerPrincipal`, `server/grpc/services/audit_service.go:53`), the database pool (8 connections on SQLite, 25 on PostgreSQL, `internal/storage/factory_pool.go:38-39`), the audit queue (4096 items, `internal/storage/store/local_audit_chain.go:488`) and the 60 s handler deadline (`server/http/timeouts.go:14`).
- So under overload every request waits and none is refused. The audit measured it on main: throughput peaks somewhere between 64 and 512 requests in flight and then falls, while latency grows without a bound short of the 60 s deadline; with thousands of requests in flight every request was answered `200`/`201` after seconds, and no audit row was lost. A caller cannot tell a saturated replica from a healthy one, and a client with a short timeout fails instead of retrying elsewhere.
- `/readyz` (`server/http/handlers/readiness.go`) reports only whether the database answers a ping (cached for 1 s). A saturated replica stays ready, so the orchestrator keeps sending it traffic. `/health` is liveness only and must stay so.
- Two failures already answer `503` with `Retry-After`: the SQLite write gate timing out (`WriteContention`, Retry-After 5, body `ServiceUnavailable`) and a storage read failing (Retry-After 2 or 5). On gRPC the write-gate case answers `Unavailable` with a `retry-after` value (`WriteContentionInterceptor`); the per-principal budget answers `ResourceExhausted`.

## Decision

Each replica limits the number of authenticated API requests it works on at once. A request over the limit waits a short, bounded time for a slot; if none frees up, it is refused with `503 Service Unavailable` and `Retry-After`, before any handler code runs. While the replica keeps refusing work, `/readyz` answers `503`, with hysteresis and a cluster-wide cap so that readiness cannot flap and cannot take every replica out at once. Probes, `/metrics` and the unauthenticated `/auth/*` routes stay outside the limit. A narrowing operation (revoke, suspend, remove, logout, end impersonation) and the break-glass routes are never refused by it.

`429` stays the answer for one caller over its own budget; `503` is the answer for a replica over its capacity.

### 1. Where the limit sits in the chain

REST, inside the `/api/v1` group (`server/http/router.go:330` onward):

```
... global chain (Recovery, RequestID, ClientIP, Logger, Prometheus, body cap, Timeout, WriteContention, CORS)
/api/v1:  Authentication -> PrincipalRateLimit -> Admission -> RequireCSRF -> ... -> handler
```

gRPC unary: `... AuthInterceptor -> GRPCRateLimitInterceptor -> AdmissionInterceptor -> NULInputInterceptor -> ...`. gRPC stream: after `StreamRateLimitInterceptor`, see sections 4 and 5.

**After authentication, not before.** Before authentication, every request with no credential or a wrong one would take a slot: an unauthenticated flood would fill the replica and every legitimate caller would get `503`. That turns the limit into a denial-of-service lever for anyone who can reach the port. After authentication, an unauthenticated request never takes a slot, so it cannot by itself make the limiter refuse an authenticated caller.

What an unauthenticated flood can still do, stated so nobody assumes more:

- It still costs the work that runs before the limiter: TLS, routing, and the credential check. A token that is not cached costs one store lookup, and that lookup is bounded per address (per /64 for IPv6) by the failed-token budget, reserved before the lookup. A flood spread over many addresses is not bounded by the server.
- That work competes for CPU and database connections with admitted requests. Admitted requests then take longer, more of them are in flight at once, and the limiter starts refusing authenticated work sooner. So a large distributed flood can indirectly cause `503` for authenticated callers. It cannot cause more harm than today, where the same flood makes every caller wait seconds; the limiter only changes waiting into a fast, retryable answer.
- The defence against that flood is in front of the server (connection limits per client and in total at the load balancer, as `api-rate-limits.md` already says) and the per-address budgets. The admission limit does not claim to stop it.

**After the per-principal budget, not before.** A caller over its own budget is answered `429` without taking or waiting for a slot. `429` is cheaper and tells that caller precisely what to do; it also keeps one heavy caller from occupying slots it would only lose to its own budget.

**Inside the 60 s handler deadline.** The global `Timeout` middleware runs before the group, so the bounded wait counts against the request deadline. The wait is far shorter than the deadline (section 7), so this never turns a wait into a `504`.

### 2. A request that already holds a database connection or an audit slot

Admission is decided once, before the handler runs, and is never revisited.

- **A refused request holds nothing of the handler's.** The handler has not run: no transaction was opened, no database connection was taken by the handler, no audit queue slot was taken, nothing was read from the secret store and nothing was written. A refused request therefore discloses nothing and owes no audit row. What ran before it is the same as for a `429` today: the credential check (its pooled connection is back in the pool before admission) and the asynchronous token last-used update, which is not an audit write.
- **A refused request is not audited.** Like `429`, it appears in the access log and in the metrics (section 8). Writing an audit row for each refusal would add database writes exactly when the replica is out of capacity, and it records no access and no change.
- **An admitted request is never cancelled by the limiter.** It keeps its slot until its handler returns, whatever the load does afterwards. The limiter does not cancel contexts, close connections or abort transactions. A request that holds a connection and waits on a full audit queue fails after the existing 10 s audit deadline exactly as today; this ADR does not change the audit write path.
- **The slot is released when the handler returns, not when the response is written.** The release is a `defer` in the goroutine that runs the handler, so it also runs on a panic (Recovery wraps the whole chain) and after the 60 s deadline has already answered `504`: a handler that keeps running past its deadline still uses the replica and still counts.

### 3. Operations that are never refused

The owner's rule: a narrowing action is never blocked. Under overload is exactly when an operator revokes a leaked token or suspends an account.

Four classes, decided per route from an explicit table (the PR 1 guard of the implementation plan forces every candidate route into it):

| Class | Routes (REST; the gRPC RPCs of the same operations are in the same class) | Admission |
|---|---|---|
| Narrowing: a restricting decision in ADR-139's sense (suspend, delete, remove, revoke, logout) | `DELETE /auth/sessions/{id}`, `DELETE /auth/tokens/{id}`, `DELETE /auth/tokens/expired`, `POST /auth/end-impersonation`, `POST /users/{id}/suspend`, `POST /users/{id}/revoke-sessions`, `DELETE .../machine-identities/{machineId}/tokens/{tokenId}`, `POST /secrets/{id}/suspend`, `POST /projects/{id}/secrets/suspend-all`, `DELETE /secrets/{id}/acl/{aclId}`, `DELETE /shares/{id}`, lease `revoke`, `revoke-own`, `revoke-all`, `POST /projects/{id}/access-review/revoke`, `DELETE /projects/{id}/invitations/{invitationId}`, role-grant and group-member removal | bypasses the limit: never waits, never refused, counted |
| Emergency | `POST /projects/{id}/break-glass` (activation), `POST /projects/{id}/break-glass/{activationId}/revoke` | bypasses the limit: never waits, never refused, counted |
| Export | the CSV and audit exports (`/audit/export`, `/audit/export.csv`, `/secrets/inventory.csv`, `/projects/{id}/secrets/inventory.csv`, `/secrets/{id}/access-log/export`, `/compliance/*.csv`, `/machine-identities/audit.csv`, `.../campaigns/{campaignId}/export.csv`) | takes a normal slot and, in addition, one of a small export sub-limit (section 4) |
| Normal | everything else under `/api/v1` | takes a normal slot |

Notes on the table:

- Break-glass activation is not narrowing; it widens access. It is exempt because it is the emergency path and an incident often comes with load. It stays behind authentication, its own audit and auto-expiry, and the per-principal budget.
- "Never refused by the admission limit" is the whole claim. A narrowing request still needs a database connection and, on SQLite, the write gate; under extreme load it can still get the existing `503` from those. It does not wait behind the admission queue for them.
- A `DELETE` is not narrowing by default: deleting an allowlist entry or a deny rule widens access. The table is explicit, and a guard forces each candidate route to be classified (implementation plan, PR 1).
- An exempt request still counts in the in-flight gauge, so operators see the load it adds; it does not take a slot from the limit. The volume of exempt requests is bounded by the per-principal budget and by the fact that each one needs a permission.
- The per-principal budget today applies to narrowing operations too: a caller that spent its budget on reads gets `429` on its own revocation. Implementation PR 2 gives narrowing operations a separate per-principal bucket with the same numbers, so a narrowing action never waits behind the same caller's reads. This is a behaviour change of the existing budget and is called out in its upgrade note.

### 4. Long requests: exports and audit streams

- **REST exports** are bounded in size (1000 rows per page, 10,000 rows per CSV or access-log export) and in time (60 s). They are the most expensive normal requests, so a few callers could fill the replica with them. Each export takes a normal slot and also one of `export_max_in_flight` export slots (default `max_in_flight / 16`, at least 2). When the export sub-limit is full, the export waits and is refused like any other request; other requests are unaffected.
- **There is no REST streaming endpoint.** The only long-lived call is the gRPC `StreamAuditLogs`, which can run for hours.
- **Streams are admitted at open, and do not hold a slot for their life.** Holding a slot for hours would leak capacity one stream at a time. A stream open takes a slot for the open itself (authentication, the first reads) and releases it when the stream reaches its steady state; the stream is then bounded by the existing three streams per principal and 128 streams per connection. An open refused by admission gets `Unavailable`.

### 5. gRPC

- One limiter per process, shared by REST and gRPC: they share the CPU, the database pool and the SQLite write gate, so two separate limits would allow twice the work the replica can do.
- A refused unary call or stream open answers `codes.Unavailable` with the message `The service is temporarily busy. Please retry shortly.` and the `retry-after` value in the trailing metadata, the same shape `WriteContentionInterceptor` already uses. `ResourceExhausted` stays the per-principal answer. gRPC clients with a retry policy retry `Unavailable` by default and do not retry `ResourceExhausted`, which matches the meaning: another replica or a moment later can serve the first; the second needs the caller to slow down.
- The narrowing and emergency RPCs (`RevokeSecretACL`, `RevokeShare`, `RevokeBreakGlass`, `RevokeMachineToken`, `RevokeLease`, `RevokeAllLeases`, `DeleteUser` and the others the class table lists) are in the same exempt classes; the table is keyed by full method name for gRPC and by method and route pattern for REST, from one source.
- No gRPC health service exists today; adding one is not part of this ADR.

### 6. The client contract

- HTTP: status `503`, header `Retry-After` in whole seconds, and a fixed body, a compile-time constant like the write-gate body: `{"success":false,"error":"Overloaded","message":"The service is temporarily busy. Please retry shortly.","code":503}`. The `error` value `Overloaded` lets a client and an operator tell shedding from a storage failure (`storage_unavailable`) or write-gate contention (`ServiceUnavailable`); it names no backend, lock or driver.
- `Retry-After` is fixed by configuration (default 2 s). Jitter is the client's job; the Go SDK and the command-line client retry `503` and `429`, honouring `Retry-After` plus random jitter, a small fixed number of times (implementation PR 4; the command-line client does not retry either status today).
- A `503` from the limiter means the request was not processed and changed nothing, so retrying a non-idempotent request after it is safe. A client cannot tell that from the body alone for other `503` causes; the documentation says that only `error: "Overloaded"` carries that guarantee.

### 7. Settings and the safe default

New keys under `server.admission` (one block for both listeners, section 5). They are new, so ADR-112's alias rules impose nothing; each gets its `docs/configuration.d/` fragment.

| Key | Meaning | Default |
|---|---|---|
| `server.admission.enabled` | turn the limit on or off | see below |
| `server.admission.max_in_flight` | admitted requests in flight per replica, exempt classes not counted | per database dialect, from the measurement plan below |
| `server.admission.max_wait` | how long a request over the limit waits for a slot (duration) | `500ms` |
| `server.admission.max_waiting` | how many requests may wait at once; the next one is refused at once | equal to `max_in_flight` |
| `server.admission.export_max_in_flight` | export sub-limit (section 4) | `max_in_flight / 16`, at least 2 |
| `server.admission.retry_after_seconds` | the `Retry-After` value | `2` |
| `server.admission.readiness.enabled` | let sustained shedding make `/readyz` answer `503` (section 8) | `true`; has no effect with SQLite or a single replica |

Validation, as for the per-principal budget: with `enabled: true`, a zero or negative number, a `max_wait` above 5 s, or an export sub-limit above `max_in_flight` stops the server at start with a message naming the key.

Why this default:

- A limit set too low refuses work a healthy replica could do: a self-inflicted outage. A limit set too high behaves exactly like today. So the safe direction is generous: the default must sit above the point where throughput stops growing, so that the limiter refuses only when queueing would add seconds of latency and no throughput.
- The default is on, with `max_in_flight` set per dialect (like `max_open_conns`) by the threshold rule of the measurement plan, from the benchmark rig, not from a developer machine. The code PR may merge before that run only with `enabled: false` as the default; a separate one-line PR turns it on with the measured value once the rule is met.
- `max_wait` 500 ms: long enough to absorb a burst at the edge of capacity (a slot frees up every few milliseconds when the replica is near its limit), short against client timeouts and against the 60 s deadline.

### 8. Readiness

`/readyz` answers `503 {"status":"not_ready","reason":"overloaded"}` while the replica keeps refusing work, in addition to today's `database unreachable`. Liveness (`/health`) never reflects load: restarting an overloaded replica only adds a cold start to the overload.

Removing a replica from the service only helps when load is uneven (long-lived HTTP/2 and gRPC connections pinned to one replica, a client that ignores the load balancer). Under even overload it moves the load to the other replicas and makes them worse, and if every replica goes not ready, the service has no endpoints at all, which is worse than `503` with `Retry-After`. Hence four rules:

1. **Entry hysteresis.** The replica reports `overloaded` only after it has refused requests in each of the last 10 one-second buckets and at least 5 percent of its admission decisions in that window were refusals.
2. **Exit hysteresis.** It reports ready again only after 15 s with no refusal and in-flight requests below half the limit.
3. **Never the only replica.** With SQLite (single node by design) and whenever this replica sees no other live replica, it never reports `overloaded`; it keeps shedding with `503`.
4. **A cluster-wide cap.** On PostgreSQL each replica writes a presence row (replica id, last seen, overloaded flag) every 5 s; rows older than 15 s are not live. A replica may switch to `overloaded` only in a transaction that confirms that, with it, fewer than half of the live replicas are marked overloaded. If that transaction cannot complete within 200 ms (the database is the bottleneck), the replica stays ready: readiness then stays as it is today, and the shedder still protects the replica. This adds one small write per replica every 5 s.

With the chart's readiness probe (period 10 s, failure threshold 3, `deploy/helm/keyorix/templates/server-deployment.yaml:293`) a replica leaves the service at the earliest 40 s after sustained shedding starts and returns at the earliest 25 s after it ends. The `/readyz` cache (1 s) stays; the overload state is read from memory and costs no database round trip.

### 9. Metrics

New series on the shared `/metrics` endpoint, documented in `docs/operations/metrics.md`:

| Series | Type | Labels | Answers |
|---|---|---|---|
| `keyorix_admission_in_flight` | gauge | `class` (`normal`, `export`, `narrowing`, `emergency`) | how busy is this replica, and with what |
| `keyorix_admission_limit` | gauge | `class` (`normal`, `export`) | the configured limits, for ratio alerts |
| `keyorix_admission_waiting` | gauge | none | how many requests wait for a slot |
| `keyorix_admission_wait_seconds` | histogram | `outcome` (`admitted`, `refused`) | how long the wait was |
| `keyorix_admission_refused_total` | counter | `transport` (`http`, `grpc`), `class`, `reason` (`timeout`, `queue_full`) | how much work was refused |
| `keyorix_admission_exempt_total` | counter | `transport`, `class` | how many narrowing and emergency requests went around the limit |
| `keyorix_readiness_overloaded` | gauge 0/1 | none | is this replica reporting overloaded |
| `keyorix_readiness_overload_transitions_total` | counter | `to` (`overloaded`, `ready`) | is readiness flapping |

`keyorix_rate_limit_rejections_total{limiter="principal"}` keeps counting `429`s. The suggested alerts in `metrics.md` get two rows: refusals above a small rate for 5 minutes, and readiness transitions above 4 per hour.

### 10. How it fits the per-principal budget

| | Per-principal budget | Admission limit |
|---|---|---|
| Protects | the replica from one caller | the replica from all callers together |
| Key | principal (address only without one) | none: one count per replica |
| Answer | `429`, `Retry-After: 1`, `error: RateLimited`; gRPC `ResourceExhausted` | `503`, `Retry-After: 2`, `error: Overloaded`; gRPC `Unavailable` |
| Client should | slow down this credential | retry later or on another replica |
| Order | first | second, only for requests within their budget |
| Narrowing operations | own bucket (PR 2) | never refused |

Twenty principals each within the default budget can already exceed what one replica can serve; the budget bounds one caller, not the total. The two limits are complementary and neither replaces the other.

## Measurement plan

Written before any run. Nothing has been run on the rig for this ADR; the run needs the owner's separate approval and the rig lock (PVE-BENCH-LOCK).

**Where.** The benchmark rig (pve01), quiet (no other benchmark or fuzz job), the server binary built from the implementation PR's head with `enabled: false` and then `enabled: true`. Load generator on a separate VM so that it does not share the server's CPUs. Raw per-second data for every cell is copied off the rig with its SHA-256; no number goes into the repository documentation except the resulting defaults.

**Workloads.** W-read: one secret value read (audited). W-meta: a metadata read (not audited). W-write: a secret create. W-mix: 80 % W-read, 15 % W-meta, 5 % W-write over 50 principals (keeps every caller within its per-principal budget, so only the admission limit acts). Backends: SQLite and PostgreSQL (pool 25). Each cell 60 s after a 15 s warm-up, three runs, median reported, spread recorded.

| Run | What | Gives |
|---|---|---|
| M1 knee | limiter off; closed loop at 1, 8, 32, 64, 128, 256, 512, 1024, 2048 in flight; every workload, both backends | throughput and p50/p99 per concurrency; `c95` = the smallest concurrency whose throughput is within 95 % of that cell's peak |
| M2 overload | open loop at 1.2x, 2x and 5x the M1 peak rate of W-mix; limiter off, then on at the candidate default | admitted p99, refusal ratio, goodput (successful requests/s), status mix, audit rows vs `200` value reads |
| M3 recovery | 60 s at 5x, then drop to 0.5x | seconds until p99 is back within 10 % of the 0.5x baseline |
| M4 narrowing | during M2 at 5x, one client revoking and re-creating a token every 100 ms | revoke p99 and status mix |
| M5 readiness | three replicas on PostgreSQL behind the chart's Service, 10 min at 2x and at 5x, plus one replica pinned with 3x the others' load | readiness transitions per replica, the minimum number of ready replicas at any second |
| M6 overhead | limiter on vs off at 1 and 8 in flight, W-read and W-meta | p50 and throughput difference |

**Threshold rules.**

- Default `max_in_flight` per dialect = 2 x the largest `c95` over the four workloads on that backend, rounded up to a power of two, clamped to 32..1024.
- The default is turned on only if all of these hold on both backends at the candidate default:
  - M2 at 2x and 5x: admitted p99 at most 3 x the p99 at `c95` and at most 1 s; goodput at least 90 % of the M1 peak; every refusal is `503` with `Retry-After` and `error: Overloaded` (gRPC `Unavailable`); no other `5xx`; audit rows equal the `200` value reads exactly.
  - M3: recovery within 5 s.
  - M4: no revoke refused by admission; revoke p99 at most 1 s.
  - M5: at most one transition to `overloaded` per replica per 10 minutes under even load; at least two of three replicas ready at every second; the pinned replica does go `overloaded`.
  - M6: p50 within 2 % or 50 µs, whichever is larger; throughput within 2 %.
- If a rule fails, the default stays `enabled: false`, the failing cell and its raw data are reported, and the design is revisited before any change of numbers. Numbers are not adjusted to make a rule pass.

## Implementation plan

Each PR has its spec in the PR body, a claims table, red proof for every guard, and runs SQLite and PostgreSQL where storage is touched.

| PR | Scope | Main tests | Red proof |
|---|---|---|---|
| 1 | `server/middleware` admission limiter and REST wiring, gRPC unary and stream-open interceptor, the class table, config keys and validation (`internal/config`, hot-file edits last and tiny), metrics, `configuration.d` fragments, upgrading note, changelog; default `enabled: false` | `TestAdmission_RefusesOverLimitWith503RetryAfterAndFixedBody`; `TestAdmission_RefusedRequestRunsNoHandlerWritesNothing` (SQLite and PostgreSQL: no row, no audit row, handler counter 0); `TestAdmission_AdmittedRequestIsNeverCancelled`; `TestAdmission_SlotReleasedOnPanicAndAfterDeadline`; `TestAdmission_UnauthenticatedFloodTakesNoSlot`; `TestAdmission_OverBudgetCallerGets429WithoutASlot`; `TestAdmission_ProbesMetricsAndAuthRoutesOutside`; `TestAdmission_NarrowingAndEmergencyRoutesNeverRefused` (iterates the class table through the real router with the limit full); `TestAdmission_ExportSubLimit`; `TestGRPCAdmission_UnavailableWithRetryAfter`; `TestGRPCAdmission_StreamDoesNotHoldASlot`; `TestAdmissionConfig_RefusesInvalidValues`; an API journey against a real server with `max_in_flight: 1` and a held export | new feature: red is compile-only for the new tests; mutation proof: remove the acquire call and each test above goes red; remove one route from the class table and the never-refused test goes red |
| 1 (guard) | `TestAdmissionClass_EveryCandidateRouteClassified`: every `/api/v1` route and gRPC method with `DELETE`, or a path or method name containing `revoke`, `suspend`, `lock`, `remove`, `end-impersonation` or `break-glass`, appears in the class table as narrowing, emergency or explicitly normal with a reason | the guard itself, report-only first under the rollout contract | watched red: add an unclassified `DELETE` route in a scratch branch |
| 2 | narrowing operations get their own per-principal bucket (behaviour change of the existing budget, upgrade note) | `TestPrincipalRateLimit_NarrowingNotBlockedByOwnReads` | red on main: a caller at `429` for reads is refused its token revocation |
| 3 | readiness: hysteresis, never the only replica, presence rows and the cluster cap (migration on both dialects) | `TestReadiness_OverloadedNeedsSustainedRefusals`, `TestReadiness_ExitNeedsCalm` (fake clock); `TestReadiness_NeverOverloadedAlone` (SQLite and one PostgreSQL replica); `TestReadiness_ClusterCapKeepsHalfReady` (PostgreSQL, three independent connections, not wrappers of one store); `TestReadiness_CapUnreachableStaysReady` | red on main: `/readyz` answers `200` while the limiter refuses (fails on the `reason`) |
| 4 | clients: the command-line client and the Go SDK retry `429` and `503` honouring `Retry-After` with jitter, a fixed number of times | transport tests with a fake server | red on main: the command-line client fails on the first `429` |
| 5 | after M1 to M6 meet the rule: turn the default on with the measured per-dialect value; `api-rate-limits.md`, `metrics.md`, `docs/SIZING.md` and the timeouts matrix updated; this ADR gets a dated note and moves to Accepted | default test | n/a |

New invariants with PR 1 (in `server/middleware/INVARIANTS.d/` and `server/http/INVARIANTS.d/`): admission runs after authentication and the per-principal budget; a refused request runs no handler; narrowing and emergency operations are never refused by admission; probes, `/metrics` and `/auth/*` are outside it.

## Consequences

- Clients see `503` with `Retry-After` under overload instead of waiting seconds; a client that retries, or a load balancer that retries on another replica, gets served sooner. A client that treats every `503` as fatal fails sooner than before; the SDK and the command-line client get retries in PR 4.
- An overloaded replica keeps latency for admitted requests near what it is at capacity.
- Readiness reflects sustained overload on multi-replica PostgreSQL deployments only; a single replica keeps serving and shedding.
- One more per-replica limit that multiplies with the number of replicas, like the per-principal budget; `docs/SIZING.md` gets the row in PR 5.

## Not covered here

- A cap on the number of connections per listener (decision D3 of the audit: left to the load balancer and the descriptor limit).
- Concurrency of password hashing on `/auth/*` (ADR-137 open decision 3).
- The audit queue when full (capacity 4096, 10 s wait); unchanged.
- What a handler does after its 60 s deadline; the limiter only keeps counting it.
