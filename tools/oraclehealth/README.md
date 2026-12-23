# oraclehealth

A fuzzer that never fails proves nothing. `oraclehealth` measures whether a Go
fuzz target's **oracle** can actually catch defects: it plants small mutants in
the code under test, runs the fuzz target against each mutant for a fixed time
budget, and records whether the mutant was **KILLED** (the oracle caught it) or
**SURVIVED** (an oracle hole). A high survival rate means the fuzzer is running
but not really checking anything.

It is **stdlib-only** and imports no project-internal packages, so it runs on
any Go module checkout — Keyorix packages or an external library.

## How it works

1. **Mutate** (`mutate.go`). The code under test is parsed with `go/ast` and a
   set of security-relevant mutation operators is applied, one at a time:

   | operator | change | the defect it models |
   |----------|--------|----------------------|
   | `cmp-*`  | `<`↔`<=`, `>`↔`>=`, `==`↔`!=` | off-by-one / inverted bound |
   | `logic-and-to-or`, `logic-or-to-and` | `&&`↔`\|\|` | widened/narrowed predicate |
   | `negate-cond` | `if c` → `if !(c)` | inverted guard |
   | `drop-error-guard` | `if … { return err }` → `{}` | dropped early-exit/error check |
   | `bound-const` | integer literal → `v+1`, `0` | moved/disabled threshold |
   | `skip-constant-compare` | `bytes.Equal(a,b)`→`true`, `subtle.ConstantTimeCompare(a,b)`→`1`, `hmac.Equal(a,b)`→`true` | skipped authentication / tamper check |

   Only non-test, non-`// Code generated … DO NOT EDIT.` files are mutated.
   A function allow-list (`-funcs`) restricts mutation to the code the target
   actually exercises, so the kill-rate is not diluted by out-of-scope files.

2. **Isolate** (`copy.go`). The module is copied once into a scratch directory
   (skipping `.git`, `node_modules`) and the copy is stamped with a
   `.oraclehealth-copy` marker file. Each mutant is written into the copy, run, then
   the file is restored before the next. The tool enforces that it never edits a real
   checkout: `-work` must be outside `-src` (equal, nested and containing paths are
   refused, symlinks resolved), a non-empty `-work` must be a previous copy (marker
   present), and `-module` is refused without the marker or if it contains `.git`.
   Copies are owner-only, and symlinks pointing outside `-src` are not copied. The
   default temp copy is removed on exit; an explicit `-work` is kept for reuse.

3. **Run & classify** (`runner.go`). For each mutant the package is recompiled and
   the named fuzz target is run as `go test -run=^$ -fuzz=^Target$ -fuzztime=<N>`
   under `nice` with `-parallel=2` / `GOMAXPROCS=2`. `-run=^$` means **only** the
   fuzz oracle runs — ordinary unit tests are skipped, so a KILL is attributable to
   the fuzz oracle and nothing else. Verdicts:

   - **KILLED** — the target itself failed (`--- FAIL: <target>`: the seed corpus or
     a generated input caught it).
   - **SURVIVED** — the target stayed green for the whole budget: an oracle hole.
   - **EQUIVALENT-SUSPECTED** — (with `-equiv`) survived *and* the mutated line is
     never executed by the package's own unit suite, so the mutant is plausibly
     behaviour-equivalent / dead rather than a true hole.
   - **TIMEOUT** — the run exceeded its wall budget without a verdict.
   - **BUILD-FAIL** — the mutant did not compile; discarded, never counted as killed.
   - **ERROR** — the run failed for a reason unrelated to the oracle (interrupted,
     toolchain/link error, out of disk, a test binary that exits early). Excluded from
     the kill rate; the tool exits non-zero. An interrupted run (SIGINT/SIGTERM) stops
     immediately and writes no report.

   Any crasher the fuzzer writes to `testdata/fuzz/<Target>/` during one mutant run
   is removed before the next, so mutants are measured independently.

   Before mutating, the **baseline** (unmutated) target is run and must report
   `--- PASS: <target>`; a non-green baseline, or a target name that matches nothing,
   aborts that target (a kill would be meaningless).

## Usage

```
go run ./tools/oraclehealth \
    -src .                               # module root to copy (or -module <prepared copy>)
    -work /path/to/scratch/copy          # where to copy it (outside -src; reusable across runs)
    -pkg internal/netutil                # package under test, module-relative
    -targets FuzzIPv4EmbeddingSSRFParity # comma-separated fuzz target names
    -funcs IsPrivateOrLinkLocal,embeddedIPv4   # optional function allow-list
    -fuzztime 15s -max 10 -seed 1 \
    -out run.json
```

Copy once, reuse across targets in the same module:

```
go run ./tools/oraclehealth -src . -work $TMP/copy -pkg internal/netutil -targets FuzzA ...
go run ./tools/oraclehealth -module $TMP/copy       -pkg internal/backupfmt -targets FuzzB ...
```

`-module` only accepts a copy this tool made (see Isolate above). For an external
library, point `-src` at its checkout (copied to scratch; the cache is never modified) and name its own `Fuzz*` target.

Output: a Markdown table on stdout plus, with `-out`, a JSON report
(`target, mutants, killed, survived, kill_rate, survivors[]` with `file:line`
and the exact mutation).

## What the kill-rate does and does not mean

- A **survivor** is not automatically a bug. It is one of: an **oracle hole** (the
  target should assert something it doesn't — the fix is a seed or a stronger
  assertion), an **equivalent mutant** (the change cannot alter observable
  behaviour), or **dead/unreachable code**. `oraclehealth` flags survivors; a human
  decides which, and that judgement belongs in the run's write-up.
- A **high kill-rate** means the oracle is sensitive to the mutations *tried on the
  functions tried* — not that the target is complete. Mutation testing can only
  refute "this oracle is weak"; it cannot prove "this oracle is strong".

## The tool's own red/green proof

`mutate_test.go` + `testdata/toy/` are the committed proof that the tool measures
what it claims. The `toy` module has one function (`Max`) and two oracles over it:
`FuzzWeak` (asserts only that the result is one of the inputs) and `FuzzStrong`
(checks against an independent reference). The behaviour-changing `negate-cond`
mutant (which turns `Max` into `min`) **must** be reported **SURVIVED** by the weak
oracle and **KILLED** by the strong one. `TestOracleHealth_RedProof` asserts exactly
that asymmetry; if the tool could not tell the two oracles apart, that test fails.
`TestCollectMutations_ToyOperators` is a fast, fuzz-free check of the mutator itself.

## Classification mode (hard-mutant benchmark)

`-classify` replaces the single fuzz run per mutant with a seed-only pass and
`-trials` independent fuzz trials (fresh fuzz cache each) and classifies each
mutant SEED-KILLED / HARD / EASY-FUZZ / RARE-FUZZ / NEVER. `-summary` prints the
class table, `-emit-hard <file>` writes the HARD mutants as a frozen list and
`-hard-list <file>` re-runs exactly that list, refusing if the source hash
changed. Procedure, A/B protocol and limits: `docs/fuzzing/hard-mutant-benchmark.md`.

```
go run ./tools/oraclehealth -src . -pkg <pkg> -targets <FuzzTarget> -classify \
  -trials 10 -fuzztime 15s -max 40 -out hard-report.json -summary -emit-hard hard.json
```
