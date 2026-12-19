# Diff-scoped mutation gate (DIFF-MUTATION-GATE-1)

`scripts/mutation-testing/diff-mutate.sh` answers one question for a pull request:
**is the fix right but untested?** It mutates only the Go lines the PR adds or
changes in security-critical packages and requires the tests (or the mapped fuzz
seed replays) to notice every mutant, or a human-reviewed list to say why they
cannot.

It complements, and does not replace, the weekly whole-package run
(`scripts/mutation-testing/run-mutation.sh`, gremlins) and the resumable per-file
driver (`mutation-resumable.sh`, [MUTD-1](mutation-resumable.md)). Those measure how
good a package's tests are; this checks that the lines a PR touched are covered by
tests that would fail if the line were subtly wrong.

## Usage

```
# from the clone, with the head ref checked out (the tests run on the working tree)
scripts/mutation-testing/diff-mutate.sh --base origin/main --merge-base      # a PR branch
scripts/mutation-testing/diff-mutate.sh --base <parent> --head <merge-commit> # a landed change
  [--dry-run]            # changed lines and mutant counts only, no tests run
  [--max-mutants 60]     # cap on mutants per run
  [--max-seconds 600]    # hard wall-clock cap for the whole run
  [--workers 2]          # mutants tested concurrently
  [--allow-truncated]    # advisory mode: a truncated run exits 0 (it is still reported as truncated)
  [--out DIR]            # artifact directory (default .scratch/diff-mutate/<head>)
  [--show-survivors]     # print survivors to stderr (default off when CI is set)
```

Requirements: `go`, `python3` (standard library only). Run it with the same
environment as other test runs: it uses the shared Go build cache, writes its
temporary files under `GOTMPDIR` when set (the RAM disk on the Mac sessions), and
removes `-trimpath` from `GOFLAGS` for its `go test` calls, as `gotest.sh` does.

## What it does

1. **Diff to lines.** `git diff -U0 base head -- '*.go'` gives the added/changed line
   numbers of the new side. Only non-test, non-generated `.go` files that match a `pkg|`
   line of `diff-mutate.conf` are kept. A diff that only deletes lines has no new line
   to mutate.
2. **Mutants on those lines only.** A small token-level mutator (gremlins cannot select
   mutants by line, and `--diff` selects none in this build) generates the operator set
   gremlins enables by default: `CONDITIONALS_BOUNDARY` (`>` `>=` `<` `<=`),
   `CONDITIONALS_NEGATION` (`==` `!=` and the ordering operators), `ARITHMETIC_BASE`
   (`+` `-` `*` `/` `%`), `INCREMENT_DECREMENT`, `INVERT_NEGATIVES` (unary minus).
   Strings, comments, raw strings and rune literals are never mutated. Operators that
   cannot compile by construction (arithmetic next to a string literal, a pointer
   type's `*`) are not generated; the remainder that still fails to build is reported as
   `not-compilable`.
3. **Tests.** Each mutant is applied with `go test -overlay`, so the working tree is
   never edited and an interrupted run leaves nothing to restore. For each mutant the
   gate runs `go test -count=1 -failfast ./<package of the changed file>` (this includes
   the package's own `Fuzz*` functions, which replay their `f.Add` and `testdata/fuzz`
   seeds without fuzzing), then, for a `fuzz|` mapping, `go test -run <regex> ./<extra
   package>`. Only the changed file's own package is run, not its reverse
   dependencies. Before any mutant the unmutated package must be green; a red baseline is
   an infrastructure result (exit 3), never a pass.
4. **Verdict per mutant.**

| status | meaning | fails the gate |
|---|---|---|
| `killed` | a test failed or panicked on the mutant | no |
| `survived` | the tests passed on the mutant | **yes**, unless listed as equivalent |
| `equivalent` | survived, and `diff-mutate-equivalents.tsv` says why that is fine | no |
| `timed-out` | no verdict within the per-mutant timeout (an infinite loop is usually a kill in practice) | no, always reported |
| `not-compilable` | the mutant does not build | no |
| `error` | non-zero exit that is neither a build failure nor a visible test failure (network, disk, tooling) | **yes**: never counted as a kill |

Exit status: `0` pass or nothing in scope, `1` survivor without an equivalents entry,
`2` usage or config error, `3` baseline red or `error` mutant, `4` truncated.

## Bounded cost, and "truncated" is never green

- `--max-seconds` (default 600) is a hard cap on the whole run, baseline included.
  Mutants not started when it expires are not run.
- `--max-mutants` (default 60) caps the mutants. When it bites, the selection is
  deterministic and takes the first mutant of every changed line before the second of
  any, so a cap never leaves a changed line untouched while another gets two.
- If either cap cut the run, the result is `truncated` (exit 4) with the number not run,
  unless a survivor was found (a survivor wins). `--allow-truncated` turns exit 4 into
  0 for an advisory check; the summary still says `TRUNCATED ... not green`.
- A package with a slow test suite (notably `internal/core`) can hit the wall-clock cap
  after very few mutants. That is the expected, visible outcome today; see the
  limitations.

## Results are private

The artifact `diff-mutate-result.json` and `diff-mutate-survivors.txt` in `--out` name
the weak spots of a security fix: they are for the reviewer and the coordinator, never
for a public PR comment or a public CI log. With `CI` or `GITHUB_ACTIONS` set, the script
prints only counts and the artifact path to stdout/stderr and logs a mutant's source text
nowhere; upload the artifact to a private store. A survivor line in the artifact reads
`SURVIVED file:line: from -> to`, followed by the original and the mutated source line.

## Configuration

- `scripts/mutation-testing/diff-mutate.conf`: `pkg|<dir prefix>|<label>[|<file glob>]`
  lines (the scope; the header says how the list was chosen) and
  `fuzz|<dir prefix>|<package>|<-run regex>` lines (extra fuzz seed replays). An empty
  scope is a config error, not a pass.
- `scripts/mutation-testing/diff-mutate-equivalents.tsv`: one tab-separated row per
  equivalent mutant: file, the original source line (trimmed), from, to, justification,
  reviewed-by. All six fields are required and the justification must be a real
  sentence. A row matches by file, line text and operator pair, so it survives line
  drift. A row nobody reviewed is not an exception: do not add one to make a PR pass,
  add the test that kills the mutant.

## Limitations (what a green result does not mean)

- **Operator set.** A fix that adds a call, a lock, a `return`, a logical negation
  (`!x`) or an `&&`/`||` has no mutable operator in the default set, so the gate can
  report `no-mutants` for a real security fix. `INVERT_LOGICAL` and statement deletion
  are the obvious extension; they are not generated here.
- **Deleted lines.** A fix that only removes code leaves nothing to mutate.
- **Affected package only.** Tests of packages that import the changed one do not run.
- **Slow packages.** Every mutant runs the package's whole suite; the per-mutant test
  selection that would fix this is MUTD-2.
- **Resumability.** The gate re-runs from scratch. A per-(file sha, test-tree sha)
  result ledger in the style of MUTD-1 would plug in at `run_gate()` (the per-mutant
  closure `one()`), skipping mutants whose file and package test tree are unchanged.

## Tests

`scripts/mutation-testing/diff_mutate_test.py` (standard-library `unittest`, also run
by pytest) covers the diff-to-lines logic, scope matching, mutant generation, the
classifier and the gate loop with a fake runner; it runs no real mutation.

```
cd scripts/mutation-testing && python3 -m unittest diff_mutate_test
```

## CI

Not wired into CI. The proposal (job, trigger paths, token scope, advisory check on
the merge queue) is in the session report for the coordinator.
