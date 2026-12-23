# Pre-registration: do virtual-time schedule harnesses find more per core-hour?

Status: PRE-REGISTRATION. This document was written and committed before any fuzzing
campaign ran with the harnesses in
[synctest-virtual-time.md](synctest-virtual-time.md). The only runs so far are
seed-only runs (`go test` with no `-fuzz`). Results will be added under "Results"
below; the sections above it stay as committed. A change to the protocol made after
a run is recorded as an amendment that gives its reason. The original text is not
edited.

## Question

Does a fuzz harness that drives a schedule of operations and virtual clock advances
inside a `testing/synctest` bubble find more distinct failing behaviours, and reach
more new coverage, per core-hour than the existing non-bubble harness for the same
component?

## Gate

- The campaign runs on pve01 only. On 2026-12-19 pve01 is reserved by HEAD2HEAD-1;
  nothing runs before that reservation ends.
- Before any campaign starts, Andrei must answer "да" to the run request **and** the
  rig gate must read `GATE=ALLOW`. Without both, nothing runs. Partial runs on
  another machine are not a substitute; they would not be comparable.
- Numbers go to the session report, never into a repo doc (no benchmark numbers in
  the repo).

## Arms

Each pair runs on the same rig, at the same time slot shape, with the same core
budget per arm.

| Treatment (bubble) | Control (existing non-bubble harness) | Note |
|---|---|---|
| `internal/oidcverify` `FuzzOIDCExpirySchedule` | `internal/oidcverify` `FuzzOIDCVerifierClaims` | both sign with a trusted key and explore exp / iat / nbf behind the signature; the control has no clock schedule |
| `internal/k8ssync` `FuzzDoWithBackoffSchedule` | `internal/k8ssync` `FuzzKeyorixFetcherHostileServer` | the control reaches `doWithBackoff` through the fetcher, with the 429 wait stubbed out (`fe.sleep` returns at once) |
| `internal/core` `FuzzLastUsedCoalescerSchedule` | none exists | no fuzzer drives the coalescer today. This arm is reported **uncontrolled**: absolute numbers only, and no comparative claim is made from it |

## Protocol

- Per arm: 3 repeats of 1 core-hour each (`-parallel=1`, one fuzz worker, 1 h
  `-fuzztime`).
- Every repeat starts from the committed seed corpus only. The cache directory
  (`GOCACHE/fuzz`) is cleared before each repeat, so repeats are independent.
- Treatment and control repeats alternate on the same host (T1, C1, T2, C2, T3, C3),
  so load drift hits both arms alike.
- Same Go toolchain (`go1.27.5`) and the same commit for both arms. The commit SHA is
  recorded in the results.
- The hang watchdog stays at its default budget (`SYNCTESTFUZZ_HANG_BUDGET` unset,
  30 s).

## Metrics

1. **Distinct failing schedules per core-hour.** A failing input is minimised by the
   engine. Two failures count as the same when their minimised inputs fail the same
   oracle at the same source line; otherwise they are distinct. Watchdog hangs,
   bubble deadlocks and bubble leaks each count by the top non-runtime frame of the
   blocked goroutine.
2. **New coverage per core-hour.** Coverage of the target package's non-test files
   after the run minus coverage from the seed corpus alone. It is measured by
   replaying the run's resulting corpus with `go test -run '^FuzzX$' -coverprofile`
   (seed replay, no fuzzing), so the measurement is the same for both arms.
3. **Planted-defect detection time (secondary).** For each planted defect in the table
   below, one extra repeat per arm with the defect switched on. Report the wall time
   to the first failure, or "not caught" at 1 h.

The headline result per pair is the median of 3 repeats for metrics 1 and 2. All
three values are reported, not only the median.

## Decision rule (fixed now)

- **Adopt** virtual-time harnesses as the pattern for the next inventory targets (the
  fallback limiter first) if, in both controlled pairs, the treatment's median is
  higher on metric 1 or metric 2, and it is not lower on the other.
- **Keep, do not expand** if the result is mixed between the two pairs.
- **Retire** the treatment harness of a pair (move it to `low`, stop adding new ones)
  if it is lower on both metrics in that pair.
- A real defect found in production code is filed privately and triaged as a finding,
  whatever the decision above says. Third-party defects never go public.

## Planted defects: shown caught before any campaign

Each defect sits behind the `synctestplanted` build tag in a test file. Production
code is never touched. Each was shown caught in a **seed-only** run (committed seeds,
no fuzzing) on 2026-12-19:

```
GOFLAGS= go test -count=1 -tags synctestplanted -run 'TestSynctestPlanted' \
  ./internal/oidcverify ./internal/core ./internal/k8ssync
```

| Defect (required) | Test | Caught by | Seed-only result |
|---|---|---|---|
| expiry off by one tick | `TestSynctestPlantedOIDCExpiryOffByOneTickIsCaught` | the model oracle (2 seeds: an expired token accepted; 2 seeds: a valid iat / nbf token rejected) | caught by 4 of 7 seeds |
| leaked goroutine | `TestSynctestPlantedLastUsedLeakedGoroutineIsCaught` | the bubble leak panic, in a child process | caught |
| lock held across a timer | `TestSynctestPlantedLastUsedLockHeldAcrossTimerIsCaught` | the watchdog `synctestfuzz: hang:` crash, in a child process (2 s budget) | caught |

| Defect (extra, oracle-strength checks) | Test | Seed-only result |
|---|---|---|
| coalescer timer three times too slow | `TestSynctestPlantedLastUsedSlowTimerIsCaught` | caught by 3 of 8 seeds |
| backoff wait one tick short | `TestSynctestPlantedBackoffWaitOneTickShortIsCaught` | caught by 3 of 6 seeds |

Each package also has a known-good control (`TestSynctestPlanted*KnownGoodControl`)
that runs the same seeds without the defect. It passes, so the oracles do not fire
on correct code.

## Threats to validity

- **Jitter.** The coalescer and k8ssync backoff draw jitter from `crypto/rand`, so a
  timeline is not bit-for-bit reproducible. Metric 1 groups failures by oracle and
  line, not by exact input, so a jitter-only difference does not count as a new
  failure.
- **Different oracles.** The treatment checks more properties than the control
  (acceptance in both directions, monotonicity, idempotency). A higher metric 1 can
  come from the oracles, not from the bubble. The results will say which oracle each
  distinct failure came from, so the two effects can be told apart.
- **Exec speed.** A bubble costs more per input than a plain call. That cost is part
  of what is measured: the metric is per core-hour, not per input.
- **The uncontrolled coalescer arm** supports no comparative claim, by design.

## Results

None yet. No campaign has run.
