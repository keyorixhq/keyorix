# Finding re-fuzz gate (AI-T3)

Patch-validation gate that maps a git diff to KFZ findings whose fuzz targets
cover the changed packages, then replays committed seed-corpus entries and runs
a short fuzz burst for each matched target.

**Script:** `scripts/fuzzing/finding-regate/regate.py`
**Tests:** `scripts/fuzzing/finding-regate/tests/` (run: `python3 -I -m unittest discover -s scripts/fuzzing/finding-regate/tests -t scripts/fuzzing/finding-regate`)
**Opt in/out:** `scripts/fuzzing/finding-regate/gate.d/`
**Backtest over merged PRs:** `scripts/fuzzing/finding-regate/backtest.py`

---

## Problem

Today a fix for a fuzz finding is reviewed by hand, and nothing in CI
replays the finding's exact reproducer or fuzzes its target when a later PR
touches the same code.  A "fix" that only patches one byte sequence, or a
silent regression of an old fix, is not caught mechanically until the
continuous rig re-finds it — which may take hours or days.

---

## How it works

```
git diff --name-only <range>
     │
     ▼
 changed_packages()
 {"internal/connect", "server/http", ...}
     │
     ▼
 For each active finding in the registry:
   derive (pkg, func) pairs
     ├─ crasher path: crashers/keyorix/<module_enc>/<FuncName>/...
     │                → strip module prefix, replace _ with /
     │                → validate FuncName in targets.d/
     ├─ repro.regression_test: "pkg/path FuzzXxx"
     │                → first token = pkg; Fuzz* words = funcs
     └─ (future) fix_prs changed files via git log
     │
     ▼
 _pkg_matches(changed_pkgs, finding_pkg)
 → matched findings
     │
     ▼
 For each matched finding / target:
   ├─ [replay] go test -run '^FuzzXxx$' -v .          (all seeds, one run)
   └─ [burst]  go test -run=^$ -fuzz='^FuzzXxx$' -fuzztime=60s .
     │
     ▼
 Print table; exit 1 on any failure
```

### Path derivation rules

The KFZ registry does not have a dedicated `watched_paths` field.  Paths are
derived at runtime from three sources, tried in this order (highest to lowest
confidence):

1. **Crasher path decoding** (most reliable for findings that have crash
   inputs in the private corpus):
   `crashers/keyorix/<module_enc>/<FuncName>/<hash>` where `<module_enc>` is
   the Go module path with `/` replaced by `_`.  Strip the prefix
   `github.com_keyorixhq_keyorix_`, split on `_` to get the repo-relative
   package path.  `FuncName` is then looked up in `scripts/fuzzing/targets.d/`
   to get the authoritative package path (targets.d wins if the mapping exists).

2. **`repro.regression_test` field**: the first whitespace-separated token
   that looks like a Go package path (`pkg/subpkg/...`).  `Fuzz*` words
   anywhere in the value become the func names.  Private-path values
   (`~/proj/...`) are skipped.

3. **`fix_prs` changed files** (not yet implemented): requires querying git
   log or the GitHub API for the PR's changed files.  Documented here as a
   future enhancement; zero findings are currently mapped via this method.

#### What is NOT mapped today

- **Upstream findings** (scope ≠ first-party, module ≠ keyorix): these have
  no fuzz target in this repo; logged as "skipped — upstream".
- **Hostile-backend findings** (H-001..H-019, F1): the hostile-backend harness
  lives outside `scripts/fuzzing/targets.d/`; those crashers sit under
  `crashers/hostile-backend/` not `crashers/keyorix/`; logged as "no target".
- **Differential and DAST findings** that have no crasher and no parseable
  `regression_test` package path.
- **Findings with only a free-text note** mentioning a package: parsing
  free-form text is fragile and is intentionally NOT done.

### Registry mapping coverage

Measured against the private fuzz-corpus registry (2026-11-18) using the
`derive_finding_targets` function in `regate_lib.py`:

| Scope | Total active | Mapped to ≥1 keyorix path |
|---|---|---|
| first-party (keyorix) | 60 | 28 (47%) |
| — with FuncName (can replay + burst) | — | 14 |
| — package-path only (reported UNCHECKED, nothing is run) | — | 14 |
| upstream | 48 | 1 (2%) |
| other (product, third-party) | 12 | 0 |
| **ALL ACTIVE** | **120** | **29 (24%)** |

The 32 unmapped first-party findings are almost entirely hostile-backend,
differential, and review/DAST findings that predate the crasher-path
convention or whose targets live outside this repo.  Six additional findings
have free-text `regression_test` values (e.g. "tests wait until the lock is
observably free") with no parseable package path and no Fuzz* func name —
those are intentionally not parsed (free-text parsing is fragile).

### Seed-corpus replay vs. burst

**Replay** (`go test -run '^FuzzXxx$'`, every committed seed as a subtest) exercises the specific input
that originally triggered the finding.  This requires that the fix committer
added the reproducer bytes as a committed seed in `testdata/fuzz/<FuncName>/`.
If no seeds are committed for a finding, only the burst runs.

A replay or burst that exits 0 but did not run the function (`no tests to run`,
`no fuzz tests to fuzz`: the func was renamed or removed) is a FAILURE, never a
pass. A finding mapped to a package only (no `Fuzz*` func) has nothing to run: it
is listed as `UNCHECKED`, and a run in which no replay or burst executed prints
`GATE UNCHECKED` instead of `GATE PASSED`.

**Burst** (`go test -run=^$ -fuzz='^FuzzXxx$' -fuzztime=60s`) runs the fuzzer for a
bounded window and catches crashes not covered by the existing seed corpus —
including mutations of the original bug.

The burst does NOT replay the private crasher bytes; those stay in the private
corpus and never enter this repository.

### Missing-seed detection

When the tool is invoked with `--registered-seeds <file>` (see the private
CI variant below), the JSON file maps finding IDs to lists of expected seed
files.  If a registered seed file is not present in `testdata/fuzz/`, the gate
fails loudly with `ReproMissingError` rather than silently skipping.  This
catches the case where a fix was merged without committing the regression seed.

---

## Running the gate

Two registries, one engine:

| mode | flag | registry | where it works |
|---|---|---|---|
| public | `--public` | `docs/security-closures.d/*.tsv` rows whose proving test is a `Fuzz*` function, plus `scripts/fuzzing/finding-regate/gate.d/` | anywhere, reads committed files only: this is the CI mode |
| private | `--registry DIR` (or `REGATE_REGISTRY`) | `fuzz-corpus/registry/findings/KFZ-*.json` | a machine with the private corpus; can replay registered crasher seeds |

Both can be combined. A FINDING that is in both is reported once.

```bash
# CI mode: the diff of a PR or a merge-queue entry, public registry, 5-minute cap
python3 -I scripts/fuzzing/finding-regate/regate.py --public \
  --diff-range origin/main..HEAD --fuzztime 60s --budget 300

# Developer use: staged changes
python3 -I scripts/fuzzing/finding-regate/regate.py --public --staged

# Show what would run; execute nothing
python3 -I scripts/fuzzing/finding-regate/regate.py --public \
  --diff-names internal/netutil/ssrf.go --dry-run

# Private registry (adds the KFZ findings)
REGATE_REGISTRY=/path/to/fuzz-corpus/registry/findings \
  python3 -I scripts/fuzzing/finding-regate/regate.py --public --diff-range origin/main..HEAD
```

### What triggers a run

A changed `.go` file triggers the findings whose fuzz-target package is the
file's package, a parent of it, or a sub-package of it. A `*_test.go` file
triggers only when its name contains `fuzz` (it may edit a `Fuzz*` function or
its oracle); any other test file cannot change what a seed replay exercises.
Non-Go files never trigger.

Limits, stated because they decide what the gate can miss:

- Matching is by package, not by dependency. A fix in a package that the fuzz
  target merely imports does not trigger the FINDING unless that package is
  also touched.
- A `Fuzz*` function in a test file whose name does not contain `fuzz` is not noticed.
- A PR that touches a large package triggers every FINDING that has a target in
  it, whether or not the PR touches the lines that FINDING fixed.

### How a FINDING opts in or out

By default a FINDING is gated when its `docs/security-closures.d/<claim_id>.tsv`
row names a `Fuzz*` function in its proving-test column. To change that, add
`scripts/fuzzing/finding-regate/gate.d/<claim_id>.tsv` with one tab-separated row:

```
<claim_id>  <in|out>  <package>  <FuzzFunc|->  <reason>
```

- `out`: the gate never runs this FINDING (also drops a private-registry KFZ id).
  Use it for a fuzz target that is too slow or flaky for a PR check, and say in
  the reason what covers the FINDING instead.
- `in`: adds `<package>` (no leading `./`) and `<FuzzFunc>` as a target of a
  FINDING whose closure is proven by an ordinary `Test*`.

The reason is mandatory and printed. A malformed row stops the gate with exit 2.
Details: `scripts/fuzzing/finding-regate/gate.d/README.md`.

### Exit codes

| code | meaning | merge effect |
|---|---|---|
| 0 | every executed check passed, no FINDING matched the diff, or the PR is from a fork (skipped, says so) | passes |
| 1 | a replay or burst failed; each failure prints `FAILED: FINDING <id> ...` | blocks |
| 2 | configuration or internal error (unreadable registry, bad `gate.d` row, unexpected exception) | blocks: the gate fails closed |
| 3 | incomplete: the wall-clock budget ran out before every burst ran; the skipped targets are listed as `NOT a pass` | blocks |

### Cost and safety controls

- **Wall-clock cap**: `--budget SECONDS` (default 300). Every `go test` runs in
  its own process group and the whole group is killed when the budget ends.
  Replays run first (they are deterministic and cheap); the remaining budget is
  split evenly across the bursts still to run, so a short budget shortens or
  drops bursts, never replays. A burst that cannot get a useful slice is
  reported as not run and the gate exits 3.
- **One run per target**: a `(package, func)` shared by several FINDINGs runs
  once; the result is printed under each FINDING that shares it.
- **Batched replay**: all committed seeds of a func replay in one `go test`
  invocation (one compile), not one per seed.
- **Burst only**: the burst uses `-run=^$`, so the package's unit tests do not
  run first.
- **No secrets**: the PR's own code runs here, so the runner passes `go test` a
  scrubbed environment (toolchain variables only, an allowlist); a token in the
  caller's environment is not visible to it. The workflow below also uses no
  secret and a read-only `GITHUB_TOKEN`.
- **Fork PRs**: skipped with a message (exit 0). A PR whose head repository
  cannot be read (deleted fork) is treated as a fork. The same change runs in
  the merge queue, where the head is always this repository.
- **Fail closed**: any unexpected exception exits 2, never 0.

### When the gate fails

The gate prints one line per failure and, under GitHub Actions, an annotation:

```
FAILED: FINDING <id> (<title>): replay <seed> of <pkg> <FuzzFunc>: exit 1. See docs/fuzzing/finding-regate.md#when-the-gate-fails
```

1. Reproduce locally with the printed command: `cd <pkg> && go test -run '^<FuzzFunc>$' -v .`
   (a replay failure), or `go test -run=^$ -fuzz='^<FuzzFunc>$' -fuzztime=60s .` (a burst).
2. A burst failure leaves its crasher under `<pkg>/testdata/fuzz/<FuzzFunc>/`
   in the runner's checkout. Reproduce with the same command; the input is in the log.
3. The failure is almost always a regression of the FINDING's fix by your change.
   Fix the change, not the gate. If the fuzz target itself is wrong, fix it in a
   separate PR, or opt the FINDING out in `gate.d/` with a reason.
4. Exit 3 is not a defect in your PR: re-run the check. If it repeats, the budget is
   too small for this diff, which is a workflow setting to raise, not something to bypass.

---

## CI workflow (proposal: not under `.github/`)

The workflow is a proposal; an owner copies it to `.github/workflows/finding-regate.yml`.
Nothing here creates it. Facts it relies on:

- **Required-check name**: the job name, `finding-regate`. Add that context to the
  branch protection / ruleset required checks.
- **It must report on `merge_group`**: a required check that does not run on that
  event blocks the merge queue forever. The workflow therefore runs on every
  `pull_request` to `main` and every `merge_group`, with no `paths:` filter (a
  path-filtered workflow does not report at all when filtered out). A PR that
  matches no FINDING pays checkout, Go setup and a dry matching pass only.
- **Effect on the merge queue**: a queue entry whose diff matches a FINDING waits
  for up to the budget (5 minutes) plus setup before it can merge. An entry that
  matches nothing waits only for setup.
- **Fork PRs**: the check still reports, green, with the skip message.
- **Rollout**: add it as a non-required check first, watch a few merge-queue
  entries, then make it required.

```yaml
name: finding-regate

on:
  pull_request:
    branches: [main]
  merge_group:
    types: [checks_requested]

permissions: {}

concurrency:
  group: finding-regate-${{ github.event.pull_request.number || github.sha }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  finding-regate:
    name: finding-regate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    env:
      # Untrusted values reach the shell only through env, never inline.
      BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}
      BASE_REPO: ${{ github.repository }}
      HEAD_REPO: ${{ github.event_name == 'merge_group' && github.repository || github.event.pull_request.head.repo.full_name }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Set up Go
        uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version-file: go.mod

      - name: Re-fuzz gate
        run: >-
          python3 -I scripts/fuzzing/finding-regate/regate.py --public
          --diff-range "${BASE_SHA}..HEAD"
          --head-repo "${HEAD_REPO}" --base-repo "${BASE_REPO}"
          --fuzztime 60s --budget 300
          --summary-file "${GITHUB_STEP_SUMMARY}"
```

Why these settings: `timeout-minutes: 10` is the hard stop above the 300 s
budget plus checkout and Go setup; `--fuzztime 60s` is the per-burst ceiling
(the budget shortens it when several targets share the diff); `permissions: {}` at
the top and `contents: read` on the job give the token no write scope;
`persist-credentials: false` keeps the token out of the checkout's git config
where the PR's code could read it; there is no `secrets.*` reference.

---
---

## What this gate does NOT verify

- **Findings fixed in external repos** (upstream, Python SDK, dashdiag):
  no keyorix fuzz target exists for them.
- **Findings without a committed seed**: the burst runs (and may catch a
  regression by chance), but the specific reproducer is not replayed.
- **Burst correctness**: 60 s is not a proof of absence.  A regression that
  requires deep corpus exploration to rediscover will not be caught within
  the burst window.
- **New findings introduced by the PR**: the gate only checks the mapped
  set of _existing_ findings; new bugs introduced are for the continuous
  rig to find, not this gate.
- **The `fix_prs` path derivation**: not implemented.  Findings whose only
  path information comes from the changed files of their fix PR are not mapped.
- **Hostile-backend and differential findings**: their harnesses live
  outside `scripts/fuzzing/targets.d/`; those findings are logged but not run.
- **Burst parallelism**: the burst uses `-parallel=2` (GOMAXPROCS=2) on a
  shared host; two concurrent burst runs may interact with other fuzzer
  sessions running on the same machine.

---

## AI-T3 extension: mutation-kill-rate per file (MUTD-1, not yet implemented)

The backlog item AI-T3-ext calls for checking the mutation-kill rate of the
touched file(s) using `gremlins` as an additional quality signal.

**Current blocker:** `gremlins` does not yet support per-file or per-package
targeting; it currently mutates an entire module.  Running it per-file would
require the MUTD-1 driver (a separate backlog item).

**How to wire it once MUTD-1 lands:**
1. After the burst step, for each changed file, run:
   `gremlins unleash --workdir . --tags fuzz --include <file>` with a
   per-file mutation count cap (e.g. 50 mutations, 30 s each).
2. Report mutation score (killed/total) per file in the gate table.
3. Exit 1 if the score drops below the configured floor (default: 60%).
4. Store results in `.scratch/regate-mutation-<sha>.json` for trend tracking.

No implementation is included here; this section is the hook for MUTD-1.

---

## See also

- `scripts/fuzzing/targets.d/` — per-target fuzz configuration
- `docs/security-closures.d/README.md` — the closure rows the public registry is read from
- `fuzz-corpus/registry/README.md` — KFZ record format and fields
- `docs/fuzzing/continuous-rig.md` — the continuous fuzzing infrastructure
