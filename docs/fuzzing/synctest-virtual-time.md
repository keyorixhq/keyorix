# Virtual-time schedule fuzzing with `testing/synctest`

SYNCTEST-HARNESS-1. Three fuzz harnesses decode the fuzz input into a schedule of
operations and bounded clock advances, and run that schedule inside a
`testing/synctest` bubble. In a bubble, `time.Now`, timers, `time.AfterFunc`,
`time.Sleep` and context deadlines all use a fake clock. That clock moves only when
every goroutine in the bubble is durably blocked. A "24 hours later" step therefore
costs no real time, and it lands exactly on the tick the schedule asked for.

Companion docs:

- [synctest-inventory.md](synctest-inventory.md): every time-dependent component and
  whether it is worth a harness.
- [synctest-preregistration.md](synctest-preregistration.md): how the value of these
  harnesses will be measured.

## Toolchain facts

Checked on 2026-12-19 with Go 1.27.5 (darwin/arm64).

**(a) The toolchain is new enough.** `go.mod` declares `go 1.27` and
`toolchain go1.27.5`. `testing/synctest` with `synctest.Test` has been stable since
Go 1.25.

**(b) `synctest.Test` works inside an `f.Fuzz` callback.** The restriction that
matters is on `T.Run`, not on `synctest.Test`:

- `T.Run` panics inside a bubble (`testing/testing.go`, `func (t *T) Run`:
  `if t.isSynctest { panic(...) }`).
- `synctest.Test` does not call `T.Run`. `testingSynctestTest` builds a child `T`
  with `isSynctest: true` and starts `tRunner` on it directly.
- The fuzz callback's `t` is a plain `*T`. `inFuzzFn` blocks only `F` methods
  (`checkFuzzFn`), so `synctest.Test(t, ...)` is legal there.
- Probe: a throwaway module outside the repo called `synctest.Test` from `f.Fuzz`.
  Both seeds passed, and a 200-hour virtual sleep measured exactly 200 h.
- The rule for harness code: never call `t.Run` inside the bubble. None of the three
  harnesses does.

**(c) Coverage instrumentation and minimisation work with the bubble.** This was
checked with a seed-only run. No fuzzing campaign was run.

- The probe binary was built with `go test -c -fuzz=FuzzBubbleInCallback`. It
  contains the coverage counters (the `_counters` symbol of the Go toolchain's fuzz package) and the
  `runtime.libfuzzerTraceCmp*` hooks, so it is instrumented.
- Its seeds pass through the instrumented binary with the bubble.
- `testing/fuzz.go` defers `SnapshotCoverage()` inside the `tRunner` that calls the
  fuzz function. `synctest.Test` returns only after every bubble goroutine has
  exited, so coverage from goroutines inside the bubble is counted in that input's
  snapshot.
- Minimisation calls the same fuzz function again for each candidate input, and every
  call creates a new bubble. No bubble state leaks between inputs.
- The deterministic clock helps minimisation: the same bytes give the same virtual
  timeline. The jitter caveat under "Limitations" applies.

## The helper: `internal/testutil/synctestfuzz`

This is a test-only package. It has no production importers.

- `Decode(data, ops, maxSteps, advances)` reads 3 bytes per step:
  - an op (`byte mod ops`);
  - an argument byte;
  - an index into a fixed table of clock advances (`byte mod len(advances)`).
  Each harness builds its advance table from the boundaries its code cares about, so
  an advance can only take one of those values. A trailing partial step is ignored.
  The schedule is capped at `maxSteps`.
- `Seed(steps...)` writes a schedule back into bytes. It is used for `f.Add` seeds.
- `Run(t, f)` runs `f` in `synctest.Test` under a **real-time watchdog** that runs
  outside the bubble. Watchdog default: 30 s; `SYNCTESTFUZZ_HANG_BUDGET` overrides it.
  - A goroutine waiting on a `sync.Mutex` is not durably blocked. If code holds a
    mutex across a timer, virtual time stops and the input hangs, and the Go fuzz
    engine has no per-input timeout.
  - When the budget runs out, the watchdog dumps every goroutine stack and panics with
    `synctestfuzz: hang:`. The engine then records a crasher instead of stalling.
- `RunChild` / `RequireChildFailure` re-run a single test in a child process. This
  lets a planted crash, deadlock or hang be asserted as a failure without taking down
  the parent test binary.

The two other failure modes come from the bubble itself:

- every goroutine blocked with no timer pending: `deadlock: all goroutines in bubble
  are blocked`;
- a goroutine left behind when the schedule returns: `main bubble goroutine has
  exited but blocked goroutines remain`.

The helper's own unit tests show each of the three failure modes happening.

## Harnesses

All three use only the in-memory code paths and need no production change: each
component already reads `time.Now` or a `now` field that defaults to it, and the
bubble fakes both.

| Fuzz target | Package | Operations | Oracles |
|---|---|---|---|
| `FuzzOIDCExpirySchedule` | `internal/oidcverify` | mint a token (exp / iat / nbf picked from tables of boundary offsets), verify one token twice, verify all tokens concurrently, rebuild the verifier with another max age, advance the clock | (i) an independent model of the golang-jwt v5 rules (60 s leeway, second-precision `NumericDate`, max age) decides accept or reject, and the verifier must agree in **both** directions; (iii) once a token is rejected as expired it is never accepted again, a verdict repeats under the same clock (idempotency), and the returned claims match the minted ones; (ii) the concurrent verify leaves no goroutine behind |
| `FuzzLastUsedCoalescerSchedule` | `internal/core` | record uses, switch the store between healthy / failing / slow, flush, flush in the background, `Stop`, burst past the key cap, idle | each write carries a recorded stamp, never one from the future; a key's successful writes never move backwards (monotonicity); while the store is healthy every recorded use is written by `t + 2*interval + 1s` (the staleness bound); the pending map stays within its cap; `Stop` on a healthy store writes everything recorded before it; a second `Stop` writes nothing (idempotency); no write starts after `Stop` returns (`INV-CORE-last-used-stop-latches-shut`); (ii) no goroutine is left behind and nothing deadlocks |
| `FuzzDoWithBackoffSchedule` | `internal/k8ssync` | script 429 (with 16 `Retry-After` forms, dates and 32-bit edge values among them), 200 and 503 responses; send a GET / HEAD / POST / PUT request with an optional deadline | at most 5 attempts; a non-idempotent request is sent once; only a 429 is retried; each gap lies in `[clamp(w), clamp(w + w/4)]`; nothing is sent after the deadline; a deadline error returns exactly at the deadline; the returned status is the last response's status; replaying the same script gives the same attempts (idempotency) |

Seeds are hand-written from the existing unit tests: the token-expiry cases in
`oidc_test.go`, the timer, backoff and Stop tests of the coalescer, and the
`backoff_test.go` table. Each harness has 6 to 8 seeds. Plain `go test` (CI) runs them
as regression tests.

## Planted defects (`-tags synctestplanted`)

Each harness has a `*_synctest_planted_test.go` file behind the `synctestplanted` build
tag. It plants a defect through a hook in the test code, never in production code, and
requires that the seed corpus catches it. Each file also has a known-good control that
runs the same seeds without the defect and must pass. Run them with:

```
GOFLAGS= go test -count=1 -tags synctestplanted -run 'TestSynctestPlanted' \
  ./internal/oidcverify ./internal/core ./internal/k8ssync
```

| Planted defect | Test | How it is planted | What catches it |
|---|---|---|---|
| expiry off by one tick | `TestSynctestPlantedOIDCExpiryOffByOneTickIsCaught` | the verifier's clock lags the bubble clock by 1 s (one `NumericDate` tick) | the model oracle, in both directions: a token that expired one tick ago is accepted, and a token that became valid one tick ago (iat / nbf) is rejected |
| leaked goroutine | `TestSynctestPlantedLastUsedLeakedGoroutineIsCaught` | a write hook starts a goroutine that blocks forever on a bubble channel | the bubble's leak panic, in a child process |
| lock held across a timer | `TestSynctestPlantedLastUsedLockHeldAcrossTimerIsCaught` | a write hook takes the coalescer mutex and sleeps 10 s | the watchdog's `synctestfuzz: hang:` crash, in a child process |
| timer three times too slow (extra) | `TestSynctestPlantedLastUsedSlowTimerIsCaught` | the flush interval is tripled | the staleness-bound oracle. This shows the bound is not vacuous. |
| backoff one tick short (extra) | `TestSynctestPlantedBackoffWaitOneTickShortIsCaught` | the injected sleep waits `d - 1ns` | the gap-lower-bound oracle |

Why the tag and not plain tests: a planted test spawns child processes and runs the
watchdog's hang budget, so it does not belong in every `go test` run. The fuzz
functions themselves are untagged, because the targets drift guard lists `Fuzz*`
functions without build tags.

## Limitations

- **Non-durable blocking stops the clock.** A mutex wait, a syscall or real I/O does
  not count as blocked. Only the watchdog turns such a hang into a crash. Components
  that touch a database, files or sockets need a seam first (see the inventory).
- **Jitter reads `crypto/rand`.** The coalescer's backoff (`jitterN`) and the k8ssync
  loop delay are randomised, so the same input can give slightly different timelines.
  The oracles are written as ranges, so no oracle depends on where in the range the
  jitter lands. Reproducing a crasher may still need a few runs. A jitter seam would
  remove this; it is proposed in the session report and not made here.
- **The model is independent but not authoritative.** The OIDC model encodes the
  golang-jwt v5 rules as documented. If the library changes its semantics, the model
  must change with it, and the harness will flag the change.
- **What the harnesses do not check:** the database-backed paths (sessions, lockout,
  approvals) and anything that runs outside the bubble (goroutines started at package
  init).
