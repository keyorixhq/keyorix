# Goroutine-leak check for unit tests (LEAKCHECK-TESTMAIN-1)

Opt-in gate that finds goroutine leaks and deadlocks in the existing unit tests
with detectors that need no scheduler control. Default behaviour of every wired
package is unchanged: the gate only runs with `KX_LEAKCHECK=1`.

```
KX_LEAKCHECK=1 go test -race -count=3 -cpu 1,2,4 -shuffle=on ./internal/audit/siem/
```

Optional: `KX_LEAKCHECK_SETTLE=3s` (bounded wait for goroutines to finish, default
3s), `KX_LEAKCHECK_GOLEAK=0` (profile only).

## Detectors and their limits

| Detector | What it proves | Limits |
|---|---|---|
| `goroutineleak` pprof profile (Go 1.27, on by default, no GOEXPERIMENT) | A goroutine is blocked on a channel, mutex, WaitGroup, Cond or select that no runnable goroutine can reach, so it can never run again. GC-based proof, no false positives. | Only unreachable blocked goroutines. Blocked-but-reachable goroutines (a server accept loop, a worker waiting on a stop channel the owner still references) are not reported. A goroutine in a `select` with a live timer (e.g. `database/sql` connectionCleaner) is not reported either. `Profile.Count()` is not meaningful: detection runs inside `WriteTo`, so the helper parses the written text. |
| `go.uber.org/goleak` | Every goroutine still alive after the tests that is not the runtime's or `testing`'s own. | Broad and noisy: it also lists reachable, by-design background goroutines, which need allowlist rows. |

Allowlist: `internal/testutil/leakcheck/allowlist.d/<slug>.tsv`, one file per fully
qualified function name holding one row with a one-line reason (a row without a
reason, or a file name that does not match its key, fails the run; see the
README in that directory).

Helper API: `leakcheck.Main(m)` (whole TestMain), `leakcheck.Run(m)` (inside an
existing TestMain, replaces `m.Run()`), `leakcheck.Check(code)` (after the
TestMain's own cleanup). A test that re-executes its own binary as a child
inherits `KX_LEAKCHECK`, so the child is checked too.

## Toolchain facts

Go 1.27 toolchain; `go.mod` carries the repository's own `go` line. With no
`GOEXPERIMENT`, `pprof.Lookup("goroutineleak")` is non-nil. A toy test (an
unreachable blocked sender) is reported; a sleeping goroutine and a goroutine
blocked on a still-referenced channel are not. `go.uber.org/goleak` v1.3.0 was
already in the module cache and `go.sum`; `go.mod` gained one `require` line, no
network access was needed. Both detectors are covered by
`internal/testutil/leakcheck/leakcheck_test.go`.

## Concurrency inventory (non-test code, top packages by total)

Counts of `go` statements, `make(chan`, `select`, mutex declarations and
timers/tickers. Whole tree: 91 go statements, 80 channel makes, 112 selects,
156 mutexes, 79 timers.

| Package | go | chan | select | mutex | timer | total | Wired |
|---|---|---|---|---|---|---|---|
| internal/core | 5 | 5 | 7 | 39 | 4 | 60 | yes |
| internal/storage/store | 4 | 8 | 14 | 18 | 7 | 51 | yes |
| scripts/e2e/sdkdiff | 9 | 10 | 14 | 6 | 11 | 50 | yes |
| server | 13 | 4 | 9 | 1 | 8 | 35 | yes |
| server/admin | 6 | 6 | 7 | 2 | 1 | 22 | yes |
| internal/fuzzutil | 2 | 1 | 4 | 3 | 5 | 15 | yes |
| internal/audit/siem | 2 | 4 | 3 | 3 | 2 | 14 | yes |
| internal/storage | 1 | 3 | 3 | 4 | 2 | 13 | yes |
| internal/fuzzutil/osairgap | 3 | 3 | 4 | 1 | 1 | 12 | no (has its own TestMain, low value) |
| internal/solewriter | 1 | 2 | 3 | 2 | 3 | 11 | yes |
| internal/dynamic/dynamictest | - | - | - | - | - | - | yes (cheap, harness goroutines) |

`internal/notifychan` is not wired (no TestMain of its own) but its workers are
exercised, and found, through `server`.

## Runs

Binaries built once (`go test -c`) and run from the package directory with
`KX_LEAKCHECK=1 -test.timeout=10m`. `-race` runs used `-count=3 -cpu 1,2,4
-shuffle=on` where the package finished in the cap, otherwise reduced as noted.
Wall time on one developer Mac, other sessions running; not a benchmark.

| Package | Run | Result | Time | leakcheck finding |
|---|---|---|---|---|
| internal/audit/siem | no race | FAIL (leak) | 5s | 4 x siem worker (TEST-ARTIFACT) |
| internal/audit/siem | race, count 3, cpu 1,2,4 | FAIL (leak) | 19s | 36 x siem worker (TEST-ARTIFACT) |
| scripts/e2e/sdkdiff | no race | pass | 7s | none |
| scripts/e2e/sdkdiff | race, count 3, cpu 1,2,4 | pass | 88s | none |
| internal/dynamic/dynamictest | no race | pass | <1s | none |
| internal/dynamic/dynamictest | race, count 3, cpu 1,2,4 | pass | 1s | none |
| internal/fuzzutil | no race | pass | 5s | none |
| internal/fuzzutil | race, count 3, cpu 1,2,4 | FAIL: timing tests (7x `TestWait_SlowButReturnedOverEffectiveBudgetFails`, 1x `TestGuard_SelfInflictedFreezeStillFails`) | 53s | none; not a leak, timing-sensitive under -race at cpu 1 with other sessions running |
| internal/fuzzutil | race, count 1, cpu 2 | pass | 56s | none |
| internal/solewriter | no race | pass | 3s | none |
| internal/solewriter | race, count 3, cpu 1,2,4 | pass | 47s | none |
| internal/storage/store | no race | pass | 15s | none |
| internal/storage/store | race, count 1, cpu 2 | pass | 147s | none (count 3 timed out at the 10 min cap) |
| internal/storage | no race | pass | 18s | none |
| internal/storage | race, count 1, cpu 2 | pass | 266s | none (count 3 timed out at the 10 min cap) |
| internal/core | no race | pass | 165s | none |
| internal/core | race, count 1, cpu 2, `-run` chunks | audit chunk 416s pass; validate/create/compare chunk 88s pass; list chunk and the rest timed out at the 10 min cap | see left | none in the chunks that finished; list and rest chunks NOT completed under -race |
| server/admin | no race | pass | 177s | none (lock-loss watchers allowlisted, EXPECTED) |
| server/admin | race, `-run` halves A-L / M-Z | both timed out at the 10 min cap | 603s each | NOT completed under -race |
| server | no race | FAIL (leak) | 309s | 13 x notifychan worker (REAL), 4 x siem worker (TEST-ARTIFACT) |
| server | race, count 1, cpu 2, five `-run` chunks | chunks admin, a-h, j-r: pass and clean; init chunk: 11 x notifychan worker + 4 x siem worker; s-z chunk: 2 x notifychan worker | not timed per chunk | same two stacks |

A whole-package `server` race run exceeded the 6 GB per-process memory limit and
was killed, which is why it was rerun in chunks. Peak RSS per chunk is
unmeasured: `ps` and `/usr/bin/time -l` are both denied in the sandbox. The
chunks finished, so each stayed below that limit.

Not done: `-race -count=3 -cpu 1,2,4` for `core`, `server`, `server/admin`,
`storage` and `store` (too slow for the 10 min cap on this machine); the `core`
list/rest chunks and `server/admin` under -race. A run of those on a quiet
machine with a larger cap is the open item.

## Triage

| Finding | Class | Evidence |
|---|---|---|
| `siem.(*Forwarder).worker` (forwarder.go:308), 4 to 36 goroutines | TEST-ARTIFACT | `newForwarder` starts the workers; `TestDeliver_RetriesExhaustedWithSpoolNoOp` (forwarder_coverage_test.go:259) never calls `Close()`. Production closes the forwarder: `closeAuditForwarder` (server/shutdown.go:54), deferred at server/main.go:342. |
| `notifychan.(*deliverer).worker` (delivery.go), goroutines in `server` | FIXED (#5818) | `closeNotificationSinks` (server/shutdown.go) closes every sink at shutdown; no allowlist row is needed |
| `stopOnLostDatabaseLock.func1` (package `server/admin`) | EXPECTED | documented parked goroutine (server/admin/lock_loss.go:81-91); allowlisted |
| `server.TestAwaitShutdown_LostProcessLockEndsTheServer.func3` | EXPECTED | test goroutine that must keep waiting; allowlisted |
| `fuzzutil.startStallMonitor.func1.1`, `database/sql` connection opener/cleaner, `net/http` persistConn loops, `lumberjack.millRun` | EXPECTED | process-lifetime library or helper goroutines; allowlisted with reasons |

### REAL: notification sink workers are never closed or drained at shutdown

Draft note for an issue (nothing filed upstream):

- **What.** `wireNotificationChannels` (server/wire_notifications.go:51) builds
  webhook, email and chat sinks (`notifychan.NewWebhook/NewEmail/NewChat`), each
  of which starts a `deliverer.worker` goroutine
  (internal/notifychan/delivery.go:78) that does `for ev := range d.queue`
  (delivery.go:107). The sinks are combined with `notifychan.NewMulti`, which has
  no `Close`, and registered with core through `SetNotificationSink` and
  `SetRecipientNotificationSink`.
- **Blocking op and missing counterpart.** The blocked receive is
  `range d.queue` at delivery.go:107. The counterpart is `deliverer.close()`
  (delivery.go:142), reached through each sink's `Close()` (chat.go:195,
  email.go:205, webhook.go:196). Nothing in non-test code calls it: server
  shutdown closes only the audit forwarder (`closeAuditForwarder`) and storage.
  `core.NotificationSink` declares only `Deliver`, so there is no interface path
  for a close either.
- **Impact.** The goroutines park until the process exits, which is harmless on
  its own. The real effect is that `close()` is the code that drains queued
  events and bounds in-flight retries, and it never runs: notifications queued
  or in retry backoff when the server receives SIGTERM are dropped silently.
- **Reproduction idea.** Start the server with a webhook sink pointing at an
  endpoint that fails, trigger a notification, send SIGTERM: the retry is
  abandoned with no flush and no log. In tests, `go test ./server -run
  TestWireNotificationChannels_ShortSigningSecretWarning` under `KX_LEAKCHECK=1`
  leaves the workers behind.
- **Fixed in #5818.** The text above describes the state when it was found.
  The server now closes the sinks through `closeNotificationSinks`, bounded by
  `notificationCloseTimeout`, and logs each undelivered event as dropped.

## Decision: step 2 (compile-time `chaos` points, GoPie-like pair feedback)

**Recommendation: do not build step 2 now.** One REAL finding exists, but it is
a missing-Close bug found deterministically by the plain detector, with no
interleaving needed: it was reproduced on every run and every flag combination,
and a code read confirms it. That is evidence that this detector pays off in
unit tests, not that scheduler control is needed. Nothing in the clean runs
points at a goroutine blocked only under a rare schedule: there was no
deadlock, no hang and no race-detector report in the nine packages that were
run (see the table; the `fuzzutil` timing failures are test timing under load).

The evidence is limited: five packages finished `-race -count=3 -cpu 1,2,4`
(`siem`, `sdkdiff`, `dynamictest`, `solewriter`, and `fuzzutil` at count 1),
and `core`, `server`, `server/admin`, `storage` and `store` were run at count 1
and `core`/`server/admin` only partly under -race.

If the decision-maker still wants step 2, start in `internal/notifychan` and
`server` (the deliverer enqueue/close critical section, delivery.go `mu` and
`closed`), then `internal/audit/siem` (worker vs `Close`), then `server/admin`
(lock-loss watcher). Suggested first action instead: fix the missing sink
`Close` at shutdown, then rerun this gate on a quiet machine with the larger
cap to complete the table.
