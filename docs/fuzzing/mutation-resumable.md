# Mutation testing: resumable runs (MUTD-1)

`scripts/mutation-testing/mutation-resumable.sh` wraps `gremlins unleash` so a
mutation run can be stopped and continued without losing finished work. It does
not replace `run-mutation.sh` and does not touch the weekly timer
(`scripts/mutation-testing/systemd/keyorix-mutation.timer`, `Tue 05:00`).

## Why

Measured on pve01 CT 100: about 148 s per mutant at 1 worker on `internal/core`
(build+link about 23 s; the full test suite dominates). A full pass over
`internal/core` is about 7 days at 2 workers, so an uninterrupted run never
finishes before the weekly timer fires again. gremlins cannot resume and cannot
select mutants by id; `--diff` selects 0 mutants in this build; `-E` (exclude
files) and `-o` (JSON output) work.

## How it works

One `gremlins unleash` per source file. Every other non-test `.go` file under
the package (subpackages included, as `gremlins ./pkg` mutates them too) is
excluded with one `-E '(^|/)<escaped path>$'`. The result JSON goes to a temp
file in the ledger directory and is renamed into place only when it parses and
has a `.files` array, so a kill never leaves a half-written entry visible to
the driver or `--report`. A SIGKILL can leave a `.tmp-*` file behind; readers
ignore it. SIGINT/SIGTERM stop the child gremlins, drop the file in progress and
exit 130.

## Usage

```
export KEYORIX_REPO=/path/to/clone      # default: current directory
scripts/mutation-testing/mutation-resumable.sh --package internal/core --ledger /var/lib/mutation-ledger/core
  [--files-from LIST]   # only these repo-relative files (one per line, # comments)
  [--max-files N]       # run at most N not-yet-done files this invocation
  [--dry-run]           # print the plan: DONE/TODO per file, nothing runs
  [--report]            # table from the ledger (see below)
  [--strict]            # also key on every non-test source of the package
  [-- <gremlins flags>] # e.g. -- --workers 2 --timeout-coefficient 6
```

`GREMLINS` selects the binary (default `gremlins`). The `-E` arguments and `-o`
are added by the driver; pass only extra flags after `--`. Exit status is
non-zero if any file produced no usable result (it is not recorded, and is
retried on the next run). gremlins exits 0 and writes no `-o` file when a file
has no mutants (v0.6.0 source); the driver records that as an entry with
`no_mutants: true` and `result: {"files":[]}`, so the file counts as done. A
non-zero exit without a result file, or a result naming any file other than the
one under test, is FAILED and not recorded. Every `--files-from` entry must be
under `--package` (otherwise exit 2).

## Ledger format

One file per finished file-run: `<slugged path>--<key>.json`, containing
`key`, `file`, `package`, `file_sha256`, `test_tree_sha256`, `gremlins_version`,
`flags`, `strict`, `no_mutants`, `date` (UTC), `duration_s` (wall time of that gremlins run,
which includes its coverage pass) and `result` (the gremlins JSON verbatim).

The key is the sha256 of: the file path, the file's sha256, the package
test-tree sha256 (all `*_test.go` and everything under `testdata/` below the
package, by path and content), the first line of `gremlins version`, the
extra flags, and the `--strict` setting (plus the sha of all non-test sources
when strict). Any change to one of these makes the old entry stop matching; old
entries stay in the ledger and `--report` shows one per file: the entry whose key
equals today's key if there is one (the driver skips on exactly that), else the
newest.

## Reading `--report`

Columns: file, KILLED, LIVED, NOT COVERED, TIMED OUT (counts of mutants from
the entry shown per file), the entry date, and STATE: `current` (entry key
equals today's key), `stale` (file, tests, version or flags changed since),
`gone` (file no longer in the list), or `-` (no `--package` given, not checked).
The last row is the total. Efficacy as `run-mutation.sh` computes it is
KILLED / (KILLED + LIVED); NOT COVERED and TIMED OUT count as neither.
A report with stale rows is a mix of dates: do not read its totals as one run.

## What is NOT solved

- Per-mutant test selection (running only the covering tests per mutant) is
  MUTD-2. Each mutant still runs the package's full suite.
- The cloud security-scope run split across nights is MUTD-3.
- **Per-file overhead is unmeasured.** Each file run repeats gremlins' coverage
  pass; `duration_s` is recorded so it can be measured, but no number exists yet
  and small files may be dominated by it.
- By default the key covers the file and the test tree, not sibling sources: a
  change to another file in the package can change this file's verdicts without
  invalidating its entry. `--strict` adds the sha of every non-test source of the
  package, so a source change anywhere in the package reruns everything. Even
  with `--strict` the key does not cover other packages the tests use, `go.mod`/
  `go.sum` or the Go toolchain: a change there never invalidates an entry.
- The orphaned gremlins child of a SIGKILLed driver is not killed. SIGTERM/SIGINT
  send TERM to gremlins itself only; the `go test` processes gremlins started may
  keep running. Either way it writes only to the driver's temp dir, never to the
  ledger.
- The new driver is not wired into the timer or `run-mutation.sh`.
- Not exercised against real gremlins (see below).

## Tests

`scripts/mutation-testing/mutation-resumable_test.sh` uses a fake gremlins
(canned JSON derived from the file content, optional sleep). It covers resume
after SIGKILL with verdicts identical to an uninterrupted run, SIGTERM, skip of
finished files, key change on file / test file / testdata / version / flags /
`--strict`, `--max-files`, `--dry-run`, `--files-from`, report totals against the
ledger, an unusable gremlins result, a zero-mutant file (recorded once, then
skipped), a work-file name collision (`pkg/grpc_server.go` vs `pkg/grpc/server.go`),
a gremlins that ignores `-E` (FAILED, not recorded), a `--files-from` entry outside
`--package`, and `--report` choosing the current-key entry over a newer stale one. It does not verify gremlins' real flag
syntax, that gremlins' own `-E` matcher selects exactly one file, or timings.
