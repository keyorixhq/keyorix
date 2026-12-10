# resguard — shared fuzz resource-measurement layer

`resguard` measures what a single fuzz input costs across every resource real
Keyorix defects have blown: RAM/CPU spikes (pkcs7 130 B→1.8 GB, the connector
gzip bomb, Azure RetryDelay -1, the bcrypt hang) and the dimensions nothing
previously metered — disk, inodes, fds, goroutines, threads, network dials,
virtual-time sleeps, log volume and DB query cost.

It is **test-only** (nothing outside `*_test.go` imports it;
`TestResguardImportedOnlyFromTests` enforces that) and it **composes**
`internal/fuzzutil/complexity` rather than duplicating its allocation meter.

## Why a separate package (not an extension of `complexity`)

`complexity` is a pure leaf — it imports only `runtime` and `time` so it adds
nothing to a fuzz binary's coverage map beyond the standard library, and answers
one question: did allocation per input byte stay bounded. `resguard` needs
`testing`, syscalls, `/proc`, `http.RoundTripper` and gorm seams. Folding that
into `complexity` would bloat the leaf every alloc fuzzer links. So `resguard`
calls `complexity.Measure` for the alloc delta (no second copy of the
`ReadMemStats` logic) and adds the environment meters around it.

## Parts

| File | What |
|------|------|
| `resguard.go` | `Cost` vector, `Probe`, cheap vs sampled measurement |
| `platform_linux.go` | getrusage CPU, `/proc` threads/fds/io (Linux) |
| `disk.go` | TempDir walk diff (files, dirs, symlinks, bytes, sparse blocks) |
| `net.go` | counting dialer/transport + **air-gap oracle** (non-loopback dial fails) |
| `clock.go` | virtual-sleep seam (Azure RetryDelay -1 shape) |
| `logmeter.go` | log-byte seam |
| `gormcost.go` | DB query/row seam (gorm callbacks) |
| `budget.go` | `Calibrate` (seed p99 × factor) → `testdata/resguard.json`, `Budget.Check` |
| `buckets.go` | cost-guided coverage buckets (PerfFuzz on `go test -fuzz`) |
| `drift.go` | cross-input leak watcher (live heap / goroutines / fds) |
| `sentinel.go` | secret-leak oracle, **unified with `taint`** |

## Minimal target shape

```go
func FuzzThing(f *testing.F) {
    net := resguard.NewNetMeter()
    p := resguard.New(f, resguard.Options{TempDir: f.TempDir(), Net: net})
    bgt, _ := resguard.LoadBudget("testdata/resguard.json")
    f.Fuzz(func(t *testing.T, data []byte) {
        c := p.Measure(len(data), func() { parse(data) })
        bgt.Check(t.Fatalf, c)
        resguard.FeedCoverage(c)        // keep cost-raising inputs
        if r := p.CheckDrift(c); r != "" { t.Fatal(r) }
    })
}
```

Each oracle's limits are documented in its doc comment: what it measures, and
what it does NOT.

## Budgets must hold for a cold process

A budget is judged on the first input of a fresh process just as much as on the
thousandth, so two rules apply to every target:

1. **A budget must hold for a cold process.** Package init, lazily built tables, pools
and caches are charged to the first measured input (`Probe.Measure` always samples
the first one). Warm them up unmetered before `Calibrate`, or calibrate cold; a
ceiling derived from warm samples fails on the first replay of a fresh run.
2. **Calibration must reach every branch.** A length-prefixed or size-claiming protocol
costs by the length it claims, not by the bytes it sent, and a branch missing from the
corpus (an accepted-TLS reply, a large claim) gets a ceiling that was never measured.
Put a large-claim seed in the corpus and use `UseBoundedAbsolute`, or exempt the known
amplification explicitly with an expiry test.

### Measuring it: `scripts/fuzzing/resguardmeasure`

A budget JSON only says what the ceiling is; the tool says how close each seed is to it
in a fresh process. It is a command and not a Go test because the measurement needs one
OS process per seed, which a test cannot give itself without re-executing its own binary.

```
go run ./scripts/fuzzing/resguardmeasure [-only REGEXP] [-out DIR] [-warm-count N]
```

For every `testdata/resguard*.json` it builds the package test binary once and replays
every `f.Add` seed and every committed `testdata/fuzz` seed of every fuzz function:
**cold** = one process per seed, **warm** = one process per function running the whole
seed set `-warm-count` times (the last pass counts). `RESGUARD_COSTLOG=1` makes
`Budget.Check` print one `RESGUARDCOST` line per measured meter (value, ceiling, whether
the ceiling is absolute), and `RESGUARD_SAMPLE_EVERY=1` makes every seed exactly measured
instead of one in 32/64. Both are off by default and do not change a verdict.

Output in `-out` (default `.scratch/resguardmeasure`): `results.tsv` (per seed and meter:
cold, warm, ceiling, cold/ceiling, cold/warm), `targets.tsv` (per-target rollup),
`nosample.tsv` (seeds that produced no sample, never silently dropped), `raw.jsonl`.
A seed is flagged when cold is above 70% of its ceiling, cold/warm is above 1.5 (only
once cold is at least 5% of the ceiling) or it fails its own budget cold.

Limits: the probe counts process-wide, so allocation by an in-process hostile server
goroutine cannot be separated from the code under test; the tool replays seeds, not the
calibration corpus itself (`Calibrate` input), so a branch missing from calibration is
found by reading the corpus, not by this tool.

The current audit (every budget, cold cost, flagged targets) is `STATE-AUDIT.md`.
