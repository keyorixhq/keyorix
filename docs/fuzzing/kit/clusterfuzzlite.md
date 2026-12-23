# ClusterFuzzLite: proposal and recommendation

**Recommendation: skip for keyorix and for the private repositories. For a future
*public* project that has no rig of its own, adopt it for public only, as the cheap
way to get tiers 2-3 on day 1.** The reasons are in [Recommendation](#recommendation).
Nothing here has been run: there is no Docker on the development Mac, and the e2e VM is
reserved by HEAD2HEAD-1. Every build and runtime claim below comes from the documentation,
and the items still to check are listed in [What a trial must check](#what-a-trial-must-check).

Sources (fetched 2026-12-19; the latest change to the ClusterFuzzLite docs was 2026-02-12):

- ClusterFuzzLite `clusterfuzzlite/docs/build-integration/go_lang.md`, `clusterfuzzlite/docs/running-clusterfuzzlite/github_actions.md`
  and `actions/run_fuzzers/action.yml` (github.com/google/clusterfuzzlite).
- OSS-Fuzz `oss-fuzz/docs/getting-started/new-project-guide/go_lang.md`. ClusterFuzzLite uses the
  OSS-Fuzz base images, and this page documents native Go fuzzing.
- GitHub docs: Actions billing (`content/billing/concepts/product-billing/github-actions.md`)
  and Actions limits (`content/actions/reference/limits.md`).

## What it is

ClusterFuzzLite is a set of GitHub Actions that build the fuzz targets in an OSS-Fuzz
builder container (`.clusterfuzzlite/{project.yaml,Dockerfile,build.sh}`) and run them
with libFuzzer. It has four run modes: `code-change` (PR), `batch`, `prune` and
`coverage`, plus an optional "continuous build" on pushes to main. PR fuzzing uses the
continuous build to drop crashes that already exist on main. Corpora, crashes and
coverage reports go to a separate "storage repo" if one is configured, which needs a
personal access token as a repository secret. Otherwise they become Actions artifacts.

## Go support and current limits

| Topic | What the docs say | Consequence for keyorix |
|---|---|---|
| Engine and sanitizer | libFuzzer only, `address` only. Go builds use native Go coverage instrumentation linked against libFuzzer. | No race detector and no CMPLOG. The engine changes from Go's own fuzzer to libFuzzer. |
| Native `testing.F` targets | Supported through `compile_native_go_fuzzer` (`go-118-fuzz-build`). The CFLite Go page mentions only `compile_go_fuzzer`; the native path is documented on the OSS-Fuzz page. | Our 511 `Fuzz*` functions (424 files) are native targets. |
| `testing.F` API | "The only `testing.F` method supported is currently `F.Fuzz()`." `F.Add()` adds no seeds while fuzzing. | About 72 harness files call other `F`/`T` helpers or read `testing.Short` (an `rg` count, not a build). Whether they build is unmeasured. Seeds must be supplied as a libFuzzer seed corpus, not through `f.Add` or `testdata/fuzz`. |
| Multi-argument targets | Allowed for native targets. | The `testdata/fuzz` corpus format (`go test fuzz v1`) is not libFuzzer's raw-bytes format, so seed conversion is needed. |
| Dictionaries | Handled as in OSS-Fuzz (a `.dict` next to the binary). | `dictgen` output works if the token format matches libFuzzer's (quoted strings). That is a small converter, not done here. |
| Toolchain | The builder image ships "the latest stable release of Golang". | `go.mod` says `go 1.27`. Whether the image's Go version is at or above that is unmeasured; a pinned image or a toolchain download in `build.sh` fixes it. |
| Private dependencies | Pass `github-token` to the build and run steps. | keyorix has none. The private repos would need the token in every step. |

## Proposed workflows (text only; `.github/**` is out of scope for this PR)

These are the four workflows the brief asks for, adapted to keyorix: `language: go`, address
only, artifacts instead of a storage repo, and no SARIF upload. They follow the upstream
defaults; every change from the defaults is commented. They also need the three
`.clusterfuzzlite/` files below.

`.clusterfuzzlite/project.yaml`:

```yaml
language: go
```

`.clusterfuzzlite/Dockerfile`:

```dockerfile
FROM gcr.io/oss-fuzz-base/base-builder-go
COPY . $SRC/keyorix
WORKDIR $SRC/keyorix
COPY .clusterfuzzlite/build.sh $SRC/
```

`.clusterfuzzlite/build.sh` (the targets are chosen from `targets.conf` by budget
priority; start with the `high` rows only):

```sh
#!/bin/bash -eu
go install github.com/AdamKorcz/go-118-fuzz-build@latest
go get github.com/AdamKorcz/go-118-fuzz-build/testing
# one line per target: compile_native_go_fuzzer <pkg import path> <FuzzName> <binary name>
compile_native_go_fuzzer github.com/keyorixhq/keyorix/internal/pqwrap FuzzOpenKeyFile pqwrap_openkeyfile
compile_native_go_fuzzer github.com/keyorixhq/keyorix/internal/pqwrap FuzzParseEnvelope pqwrap_parseenvelope
```

`.github/workflows/cflite_pr.yml` (code-change mode):

```yaml
name: ClusterFuzzLite PR fuzzing
on:
  pull_request:
    paths: ['**.go', 'go.mod', 'go.sum', '.clusterfuzzlite/**']   # upstream: '**'
permissions: read-all
jobs:
  PR:
    runs-on: ubuntu-latest
    concurrency:
      group: ${{ github.workflow }}-${{ github.ref }}
      cancel-in-progress: true
    steps:
      - name: Build Fuzzers
        id: build
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1   # pin to a commit SHA, as every other action in this repo is
        with:
          language: go
          sanitizer: address
      - name: Run Fuzzers
        id: run
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fuzz-seconds: 300          # upstream: 600; this is the total for the job, not per target
          mode: 'code-change'
          sanitizer: address
          output-sarif: false        # upstream: true; see "Disclosure"
```

`.github/workflows/cflite_batch.yml` (batch mode):

```yaml
name: ClusterFuzzLite batch fuzzing
on:
  schedule:
    - cron: '0 3 * * *'          # upstream: every 6 h; once a night outside the merge-queue peak
permissions: read-all
jobs:
  BatchFuzzing:
    runs-on: ubuntu-latest
    steps:
      - name: Build Fuzzers
        id: build
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: go
          sanitizer: address
      - name: Run Fuzzers
        id: run
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fuzz-seconds: 3600
          mode: 'batch'
          sanitizer: address
          output-sarif: false
```

`.github/workflows/cflite_cron.yml` (prune and coverage):

```yaml
name: ClusterFuzzLite cron tasks
on:
  schedule:
    - cron: '0 5 * * *'
permissions: read-all
jobs:
  Pruning:
    runs-on: ubuntu-latest
    steps:
      - name: Build Fuzzers
        id: build
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: go
      - name: Run Fuzzers
        id: run
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fuzz-seconds: 600
          mode: 'prune'
  Coverage:
    needs: Pruning
    runs-on: ubuntu-latest
    steps:
      - name: Build Fuzzers
        id: build
        uses: google/clusterfuzzlite/actions/build_fuzzers@v1
        with:
          language: go
          sanitizer: coverage
      - name: Run Fuzzers
        id: run
        uses: google/clusterfuzzlite/actions/run_fuzzers@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fuzz-seconds: 600
          mode: 'coverage'
          sanitizer: 'coverage'
```

The continuous-build workflow (`upload-build: true` on push to main) is left out on
purpose. Without it, PR mode cannot tell a new crash from an old one. With it, every
merge runs one more container build.

## Cost: public keyorix versus the private repositories

| | Public (`keyorixhq/keyorix`, verified `public`) | Private repositories |
|---|---|---|
| Runner minutes | Free: standard GitHub-hosted runners in public repositories do not draw from the included compute. | Charged against the plan's included compute, then at the standard rate. The docs give $0.006 per Linux minute. |
| Concurrency | Shared: 20 concurrent jobs on the Free plan (40 Pro, 60 Team). | Same limit, shared with all private CI. |
| Artifacts | Storage counts toward the account's artifact allowance; retention applies. | Same. |

Monthly runner cost for a private repository, computed from the published rate and **not
measured**. Container build time is unknown until a trial runs, so it is a parameter B in
minutes:

| Workflow | Runs per month | Minutes per run | Cost per month |
|---|---|---|---|
| batch, nightly, 1 h | 30 | 60 + B | $10.80 + $0.18·B |
| prune + coverage, nightly | 30 | 20 + 2B | $3.60 + $0.36·B |
| PR, 5 min | P PRs | 5 + B | P · (5 + B) · $0.006 |

For example, with B = 10 and 300 PRs a month, that totals about $46. For the public repository
the money is zero, but the concurrency is not: see below.

## How it interacts with our rig tiers

| Tier | Today | What ClusterFuzzLite would add |
|---|---|---|
| 1. Seed replay, every PR | Plain `go test` in the test-suite legs. | Nothing: CFLite does not replay `testdata/fuzz`. |
| 2. Fuzz-changed, every PR | `fuzz-plan` plus `fuzz (shard N)` jobs in `ci.yml` run Go's native fuzzer on the targets a diff affects (`scripts/ci/fuzzplan`). | A second engine (libFuzzer) on the same targets. "Affected fuzzers" selection needs the storage repo (coverage-based); without it, it fuzzes all built targets for `fuzz-seconds` total. This duplicates tier 2 at a cost of one more PR job. |
| 3. Nightly rig | fuzz-harness `fuzz-runner.sh` on our own hardware: every target to its budget, corpus in the private `fuzz-corpus` repository, harvest, triage, dead-man check. | One 2-core runner for an hour: far less than the rig. Its corpus would live in artifacts or a storage repo, separate from `fuzz-corpus`. |
| 4. Burst | On demand on the rig. | Nothing. |

**The concurrency limit is the binding constraint.** `ci.yml` already runs about 30 jobs per
PR (18 test-suite shards among them), and the FUZZ-OPT track excluded ClusterFuzzLite
because it "would compete for the 20-job CI limit". A PR-mode job adds one more job to
every PR and merge-queue run.

**Disclosure.** In a public repository, Actions artifacts can be downloaded by anyone
with read access, which means any signed-in GitHub user. A crash input in a third-party library (for example a Go
module we fuzz through `libconformance`) would be published the moment the job uploads
it. That breaks the rule that third-party defects never go public. Running in public would
need a target allowlist that excludes third-party-facing harnesses, plus
`output-sarif: false`.

## Recommendation

**Skip for keyorix; skip for the private repositories.**

1. Tiers 2-4 already exist with a richer engine setup (Go's native fuzzer with our
   oracles, the rig's budgets and corpus pipeline). CFLite would duplicate tier 2 and add
   a weaker tier 3.
2. It costs one more job per PR under a concurrency limit that already shapes `ci.yml`.
3. The native-Go path drops `F.Add` seeds and most of the `testing.F` API that about 72
   harness files use. Harnesses would need changes or exclusions before the build even
   succeeds (unmeasured; see below).
4. Public artifacts conflict with our disclosure rule for third-party crashers.
5. For the private repositories, every minute is billed, and the rig already serves them.

**Adopt for public only** is the right call for a *new public* project with no rig. Free
minutes and four copy-paste workflows give it tiers 2-3 on day 1. Its harnesses are new,
so they can be written to the `F.Fuzz`-only subset from the start. This is the
[day-1 checklist](day-1-checklist.md)'s pointer.

## What a trial must check

These need a container build, which is pending the e2e VM, before anyone revisits the
recommendation:

- build time B for the `high`-priority targets, and how many of them build under
  `go-118-fuzz-build` unchanged;
- whether the builder image's Go version meets `go 1.27`;
- exec/s of one target under libFuzzer compared with `go test -fuzz` on the same runner type.
