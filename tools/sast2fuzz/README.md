# sast2fuzz: SARIF alerts -> inert fuzz-harness skeletons -> verdicts

Offline and deterministic: no network, no model calls, no timestamps. Design,
caveats and the CI proposal: [`docs/fuzzing/sast2fuzz.md`](../../docs/fuzzing/sast2fuzz.md).

```sh
go build -o .scratch/sast2fuzz ./tools/sast2fuzz/cmd/sast2fuzz

# 1. One skeleton per alert (CodeQL, gosec and Semgrep SARIF, deduplicated).
.scratch/sast2fuzz emit -sarif codeql.sarif,gosec.sarif -root . -out .scratch/sast2fuzz/emit

# 2. Or one skeleton per chokepoint cluster (go/packages + VTA call graph +
#    dominators). -sinks file:line:kind,... replaces -sarif for SARIF-free runs.
.scratch/sast2fuzz cluster -sarif codeql.sarif -root . -patterns ./... -explain -out .scratch/sast2fuzz/cluster

# 3. After a reviewed fuzz run with -coverpkg coverage, annotate every alert.
.scratch/sast2fuzz classify -manifest .scratch/sast2fuzz/emit/MANIFEST.tsv \
  -cover run.cover -log run.log -out .scratch/sast2fuzz/verdicts.tsv
```

`-out` must be outside the module tree or under a directory whose name starts
with `.` or `_`, or under `testdata`. The tool will not write skeletons into
product packages. `Plan.Write` also refuses to overwrite a file it did not
generate.

**Skeletons are untrusted.** Each one starts with `f.Skip`, carries a
`//sast2fuzz:beacon` line and `TODO(oracle)` / `TODO(fixture)` markers, and
needs review and a red proof before it runs. Check one without running it:

```sh
GOFLAGS= go vet -overlay overlay.json ./<pkg>   # overlay maps <pkg>/sast2fuzz_*_test.go to the -out copy
```

Verdicts: `validated` (sink line covered and its oracle marker
`sast2fuzz-oracle alert=<id>` fired), `reached-clean`, `not-reached` (the
evidence names the `-coverpkg` to add when the line was not instrumented) and
`out-of-scope`.

Tests (`go test ./tools/sast2fuzz/...`) use only synthetic fixtures:
`testdata/synth` (`*.tmpl`, so the go tool and the CI scanners skip it),
`testdata/sarif`, `testdata/annotate` and goldens. Regenerate the goldens with
`-update` and review the diff.
