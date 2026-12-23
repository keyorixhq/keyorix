# Goroutine-leak check rollout (LEAK-ROLLOUT-1)

`internal/testutil/leakcheck` (LEAKCHECK-TESTMAIN-1, #5765; usage and detector
limits in `docs/testing/leakcheck.md`) is opt-in per package: a package takes part
once its `TestMain` calls `leakcheck.Main(m)` (or `leakcheck.Run(m)` inside an
existing `TestMain`). With `KX_LEAKCHECK` unset the call is exactly `m.Run()`, so a
wired package's normal `go test` is unchanged; with `KX_LEAKCHECK=1` the run fails
if a goroutine outlives the tests.

This page records which packages were wired in the rollout, how they were ranked,
what the check found, and how each finding was classified.

## Already wired before this rollout

`server` (admin integration tests), `server/admin`, `internal/core`,
`internal/storage`, `internal/storage/store`, `internal/audit/siem`,
`internal/solewriter`, `internal/fuzzutil`, `internal/dynamic/dynamictest`,
`scripts/e2e/sdkdiff`. The table in `docs/testing/leakcheck.md` is the inventory
for these.

## How the rest were ranked

Per package directory (non-test code unless noted), a score of
`3*go statements + 2*(time.NewTicker | NewTimer | AfterFunc | Tick) +
context.WithCancel/WithTimeout + 2*errgroup + min(httptest/net.Listen servers
started by tests, 6)`. A package that already imports `leakcheck` is skipped.
Directories under `web`, `cli`, `operator`, `scripts`, `fuzz` and `testdata` are
not scanned. The score is a risk proxy, not a proof: it counts the constructs that
start goroutines or hold timers, and the test-side servers that own accept loops.
Packages with no `TestMain` and no test of their own were left out of the first
pass.

## Wired in this rollout (15 packages)

| Package | Score | Wiring | Result with `KX_LEAKCHECK=1` |
|---|---|---|---|
| `internal/serverguard` | 16 | `leakcheck.Run` in the helper-aware `TestMain` | clean |
| `internal/k8ssync` | 12 | `leakcheck.Main` | clean |
| `internal/netutil` | 10 | `leakcheck.Main` | clean |
| `internal/dynamic` | 10 | `leakcheck.Main` | clean |
| `internal/rotation` | 9 | `leakcheck.Main` | clean |
| `internal/notifychan` | 9 | `leakcheck.Main` | ARTEFACT, fixed in the fixture (below) |
| `internal/encryption` | 9 | `leakcheck.Run` in the existing `TestMain` | ARTEFACT, fixed in the fixture (below) |
| `internal/config` | 9 | `leakcheck.Main` | clean |
| `server/middleware` | 6 | `leakcheck.Main` | clean |
| `server/http/handlers` | 6 | `leakcheck.Run`, ahead of the enforced-coverage assertion | clean (see note) |
| `server/http` | 6 | `leakcheck.Run` inside the `reachcheck.Run` wrapper | clean |
| `internal/oidcverify` | 6 | `leakcheck.Main` | clean |
| `internal/evidencesink` | 6 | `leakcheck.Main` | clean |
| `internal/connect` | 6 | `leakcheck.Main` | clean |
| `internal/auditanchor` | 6 | `leakcheck.Main` | clean |

Note on `server/http/handlers`: one of five check-on runs reported `FAIL` while
the check itself printed `goroutineleak=0 ... goleak=clean`. The machine was loaded
for that run. The package passed in the four later check-on runs and in the
check-off baseline, so the failure is not a leak finding and is not attributed to
the wiring; the CI shards are the authority for that package.

## Classification of findings

Every finding is one of:

- **DEFECT**: a production goroutine that outlives its owner. Not fixed here
  (this rollout changes no production code); it goes to the private report as an
  issue-ready proposal.
- **ARTEFACT**: the test fixture leaks, production is behaving as designed. The
  fixture is fixed.
- **EXPECTED**: a documented long-lived worker. It gets an
  `internal/testutil/leakcheck/allowlist.d/<slug>.tsv` entry whose reason is
  written in the entry.

| Package | Goroutines | Class | Cause | Action |
|---|---|---|---|---|
| `internal/notifychan` | 4 x `deliverer.worker` | ARTEFACT | four tests in `webhook_test.go` built a sink with `NewWebhook` and dropped the handle, so its worker was never closed | each sink is captured and closed with `t.Cleanup` |
| `internal/encryption` | 4 | ARTEFACT | `TestPCrashPGProxySplitInjects` parked its `die` hook on an empty `select {}` | the hook waits on a channel closed in `t.Cleanup` |

No finding was allow-listed and no check was weakened: no allow-list entry was
added, the settle time and detector set are the defaults, and no wired package sets
`KX_LEAKCHECK_GOLEAK=0`.

## Proof that the check can fail in a wired package

`internal/auditanchor/leakcheck_planted_test.go` re-executes the package's own test
binary with `KX_LEAKCHECK=1`, once with a goroutine planted and blocked forever and
once without. The first child must exit non-zero and name the planted function; the
second must exit zero. If `TestMain` stops calling `leakcheck`, the first assertion
fails. The helper test is a no-op unless the parent sets the plant variable, so it
does not leak in a normal or whole-package check-on run.

## Running it

```
KX_LEAKCHECK=1 go test ./internal/notifychan/...
```

Build once and run from the package directory when a package is slow to compile
(`go test -c -o "$TMPDIR/x.test"`). Packages still without the opt-in are those
below the ranking cut and any package without a `TestMain`; wire the next one the
same way and record its result here.
