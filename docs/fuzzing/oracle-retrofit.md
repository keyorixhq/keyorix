# Oracle retrofit: replaying committed corpora under new oracles

Many harnesses were written with one question in mind. Their committed seeds and
corpus inputs reach states that a newer question could also be asked of. This runner
replays those inputs, without editing any harness, and asks the newer questions.

Replay only: no mutation, no fuzzing campaign. A default run takes a few minutes.

```
scripts/fuzz/oracle-retrofit.sh [--race] [--only <pkg>] [--count N] [--list]
```

## How it works

1. For each package in `scripts/fuzz/oracle-retrofit.targets` the runner generates
   `zzz_retrofit_test.go` from `internal/fuzzutil/retrofit/inject/*.tmpl` and compiles
   the package test binary with `go test -c -overlay=...`. The file never lands in the
   tree, so no harness changes.
2. The generated file calls `retrofit.Install()` from `init()` (tee of `os.Stderr` and
   the std `log` output through a scanned pipe) and registers `FuzzZZZRetrofit`, a fuzz
   target with one seed. It runs after the real fuzz targets in each `-test.count`
   pass and takes a snapshot: goroutines by creation site, heap after two GCs, counts
   of ERROR-level lines and of recovered-panic lines.
3. The binary runs `-test.run '^Fuzz' -test.count=3`. Snapshots go to `$KX_RETROFIT_OUT`.
4. `internal/fuzzutil/retrofit/judge` reads the verbose log and the snapshots,
   applies thresholds and `scripts/fuzz/oracle-retrofit.allow.tsv`, and prints
   one verdict per line. The runner exits non-zero on any unclassified verdict.
5. A policy stage (`server/http/oracle_retrofit_policy_test.go`) drives the real router.

## Oracles

Each is switchable: `KX_RETROFIT_ORACLES=goroutine,errlog` (comma list; default all).

| name | question | verdict rule |
| --- | --- | --- |
| `goroutine` | does a creation site keep growing after inputs finish? | site count grows between the last two passes |
| `errlog` | did the code log at ERROR for an input the test calls fine? | any ERROR line not in the allowlist |
| `time` | is one input far slower than its siblings? | > max(2 s, 20 x median), 10 ms floor (`KX_RETROFIT_TIME_FACTOR`) |
| `mem` | does heap keep growing over a few passes? | growth over `KX_RETROFIT_MEM_GROWTH_MIB` (default 16) |
| `panic` | was a panic recovered where the test cannot see it? | recovered-panic log line |
| `race` | does replay trip the race detector? | `--race` on the runner |
| `replay` | does the plain replay itself fail? | non-zero exit of the binary |
| `identity-swap` | is a call that succeeds for the admin also allowed for a lower-privileged or other-project principal? | status, body shape or header names differ from the denial |
| `existence-leak` | can a caller tell a hidden object from a missing one? | the two answers differ in status, body shape or headers |

Policy oracles skip with `KX_RETROFIT_SKIP_POLICY=1`.

### Policy oracles and ADR-096

The policy stage walks the chi router and takes the GET routes whose only path
parameter is `{id}` under `/projects/{id}`. For each, an existing success as the admin
is repeated as a user with no grants and as a user with a grant on project B only. The
expected answer is a denial that is the same for "exists, hidden" and "does not exist"
(ADR-096: 403 for both, with a real 404 for holders of the global permission). A route
that answers a hidden object differently from a missing one is a failure unless a row in
`policyAllow` cites the ADR or spec line that says otherwise. Routes where the ADRs do
not say anything are logged as `QUESTION`, never failed.

Not covered (listed as questions for the owners, not failures): object-addressed
routes that are not under `/projects/{id}`, for example `/configs/{id}`,
`/configs/{id}/leases`, `/notification-channels/{id}/retry-policy`,
`/secret-access-requests/{requestId}` and `/user/{userId}`. Their scope is derived from
the object, so the swap needs per-route fixtures.

## Allowlist

`scripts/fuzz/oracle-retrofit.allow.tsv`: `pkg-glob  oracle  regexp-over-detail  class  reason`.
Classes: `false-positive` (the behaviour is intended), `harness` (the fixture creates the
condition), `known-open` (a real defect tracked elsewhere; the reason names a private
reference, never input bytes). A row without a reason is a parse error. Input bytes and
private notes never go into the repository; defects are reported privately by file path and
sha256 of the input.

## Adding the next oracle in one place

1. Add a field to `Snapshot` in `retrofit.go` if it needs a per-pass measurement
   (otherwise skip this).
2. Add a name constant and a branch to `Judge` in `judge.go`.
3. Add the planted-shape test in `retrofit_test.go`.

The runner, the template and the allowlist need no change.

## Honest limits

- Reached states only. An input that never reaches a code path says nothing about it.
- Loggers built before `Install` (package-level `slog` handlers bound to the real stderr)
  are not seen. Tests that capture logs into a buffer hide them from `errlog`.
- Leak attribution is per package and creation site, not per input.
- Timing is noisy on a loaded machine. The 2 s floor and 20x factor are set against that,
  and runs that pass only on a quiet host are not claimed as a pass.
- Memory growth over three passes is a coarse signal.
- Separate Go modules are not included. No mutation is run.
- The recorder adds one reader goroutine. The hostile harness census ignores it
  (`ignoredGoroutine`), other census-style harnesses would need the same line.
- Only packages in the targets file are covered. `errlogcheck`/`reachcheck` work in flight
  elsewhere is not yet on main; unify with it once it lands.

## CI parity

Nothing here relies on superuser or on wall-time to pass: the time rule has a floor,
and the policy test uses in-memory storage.
