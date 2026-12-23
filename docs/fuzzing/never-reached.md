# Never-reached map: code that neither replay nor DAST runs

`tools/sinkinv never` lists, per package and per function, whether the
function was reached by merged fuzz replay and by a DAST run, which sink
classes sit inside it, and which entry-package function reaches it. Its last
section is a backlog of the functions that are in neither source, hold a sink
and can be called from an entry point: input for harness priorities. It reports
gaps, never findings, and generates nothing.

## Inputs

| input | flag | required | produced by |
|---|---|---|---|
| merged replay profile | `-fuzz a.out,b.out,…` | yes | `scripts/fuzz/sast-coverage-gap.sh` writes one text profile per fuzz package under `.scratch/sast-cov/fuzz/`; `sinkinv` merges a comma list itself (counts add up per block) |
| DAST profile | `-dast dast.out` | no | the coverage-instrumented server of `docs/fuzzing/dast-coverage-recipe.md` (`go tool covdata textfmt`). **None exists yet.** |
| sink inventory | (implicit) | built in | `sinkinv scan`, the same `Scan` walk; classes in `sast-coverage-gap-design.md` |
| git hotspots | `-recent files.txt` | no | files changed in the recent window (`git log --name-only`); +2 score |
| ADR rows | `-adr dirs.txt` | no | package dirs named by an ADR conformance row; a package without one gets +2 |

Replay profiles must be taken with `-coverpkg` set to the packages that hold
sink rows, as the script does; a function outside that set is not instrumented.

## What "reached" means, per source

For each function the tool takes its declaration line extent and asks the
profile for coverage blocks inside it.

- **yes**: at least one block inside the function has a count above zero.
- **no**: the profile instruments the function (it has blocks) and none ran.
- **unknown**: not measured. Either no profile was given for that source, or
  the profile has no block inside the function (file outside `-coverpkg`, or a
  function without statements). Unknown is never folded into `no`: a missing
  DAST profile must not read as "DAST did not reach it".

Replay means seed-corpus replay only (no mutation, 60 s cap per package). DAST
counters describe what the process executed while it served requests, start-up
included, hostile or not. "Reached" says a line ran, not that its sink was fed
a hostile value.

A sink inside a package-level declaration has no function extent; it gets one
pseudo-function `<package-level>` per file.

## Entry points and callers

"Callers from untrusted entry points" uses the existing reach data, not
`go/types`: the name-based forward walk of `scan.go` (`reachInfo`) from the
exported functions of `server/http`, `server/grpc`, `server/middleware`,
`internal/backupfmt` and `internal/config`. The walk is breadth first, so the
recorded **nearest entry** is the entry function with the fewest hops, and the
hop count is shown. Method calls resolve by name across all packages, so
reachability over-approximates (a function can look reachable that no request
reaches) and calls through function values or interfaces whose method names
differ are missed. The tool gives one nearest entry per function, not the full
set of callers.

## Output

`sinkinv never -root . -fuzz … [-dast …] [-recent …] [-adr …] [-md f] [-json f] [-funcs-tsv f] [-top 30]`

- Markdown (stdout by default): a per-package table (functions, replay and
  DAST yes/no/unknown, functions with a sink, entry-reachable, backlog count)
  and the top-N backlog. Without a DAST profile the Markdown says so at the top.
- JSON: package roll-up, backlog, and every function.
- TSV: one line per function.

Backlog membership: product file, at least one sink, reachable from an entry
function, replay `no`, DAST not `yes` (so `no` or `unknown`). Rank: highest
sink class weight (`classify.go`) + extra distinct classes + 2 if recent + 2 if
the package has no ADR row; ties by fewer hops, then file and line.

Output is digest-only: paths, function names, sink class names, counts. It
carries no source text and no input bytes.

## What this does not verify

- Not that a sink is exploitable, or that a harness would find anything.
- Not that a covered function was exercised with hostile input.
- Entry reach is syntactic and over-approximate; a backlog row can be dead in
  practice, and a row missing from it can still be reachable.
- Function-level state: a function marked `yes` may still have unrun sinks;
  sink-line coverage is in `sast-coverage-gap.md`.
- With no DAST profile the backlog is "not replayed", an upper bound.
