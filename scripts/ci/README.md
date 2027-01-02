# scripts/ci

Helpers used by CI workflows, or run locally next to them.

| Script | Run by | What it does |
|---|---|---|
| `failure-issue.sh` | scheduled workflows | Opens one GitHub issue per failing scheduled job, comments on repeat failures (at most once per N hours when `FAILURE_ISSUE_MIN_COMMENT_HOURS=N`, used by the 3-hourly govulncheck run), and closes the issue when the job goes green. |
| `check-bug-origin-block.sh` | CI (`ci.yml`) | Checks that a `fix(...)` PR has filled in its "Bug origin" block (Introduced-by, Detected-by, Class, Severity). |
| `check-fail-to-pass.py` | nothing yet (report-only; wiring patch in the FAIL-TO-PASS-1 report) | For a security-fix PR (title `fix(security…)`/`security:` or a `security` label), runs the Go tests the diff added or changed on the merge-base tree with the PR's non-test files reverted, and reports a NEW test that is green there (GREEN-ON-BASE: it does not exercise the fix). Tests that cannot compile on base are listed as unverifiable, not passed. `// fail-to-pass: control` above a test marks a deliberate green control. `KEYORIX_FAIL_TO_PASS_ENFORCE=1` fails on a finding. Does not see a missing test, runs no build-tagged or Postgres tests, and a fix that adds a symbol its tests use is unverifiable. |
| `check-ledger-row.sh` | nothing yet (warn-only; wiring diff in the LEDGER-ROW-LINT-1 report) | Warns when a fix PR (`check-bug-origin-block.sh --is-fix`, minus scopes ci/build/deps/docs/main/ci-flakes) adds no `docs/security-closures.d/*.tsv` row and adds no test that an existing row names, or appends an `- **INV-...**` bullet to a package `INVARIANTS.md` instead of an `INVARIANTS.d/` fragment. `KEYORIX_LEDGER_ROW_ENFORCE=1` fails; `--self-test` proves it. Does not check the row's truth, and does not see a fix titled `test(...)`. |
| `precheck-open-prs.sh` | the merge coordinator, **locally** | Rebases each listed open PR onto current `main` in a throwaway worktree and runs the checks that tend to fail only inside the merge queue. |
| `queue-tip.sh` | `queue-tip.yml` (workflow_dispatch only, shadow: no trigger on pull_request or merge_group, not a required check) | Queue-tip check: on main + the PRs already in the merge queue (queue order, a queued PR that does not merge is skipped) + one PR, FAILs on a merge conflict, a stale `faulty_storage_generated.go` or `docs/state-map/stores.tsv`, a compile error (`go list -export ./...`), the `QT_GUARDS` packages' guards, or a stale OpenAPI client when an OpenAPI input changed. Last line `PASS` or `FAIL: <reason>`. Run it locally in a clean clone: `scripts/ci/queue-tip.sh [--queue-file F] PR HEAD MAIN`. The workflow reads the queue in a step that runs no PR code and saves no cache; the trust boundary is in the workflow header. `--self-test` (via `TestQueueTipSelfTest`) covers parsing, the verdict line and the guard selection. |
| `select-affected.py` | CI (`ci.yml`: `select`, on merge_group) | Merge-queue selection: from the entry's diff against `merge_group.base_sha`, the affected root-module packages (changed + importers), the test-suite legs that run, and the path gates of the heavy jobs. Full suite on go.mod/go.sum, `internal/testutil/**`, `ci.yml`, `scripts/ci/**`, the leg definitions or a generated-code input, and on any error; the three guard data files `scripts/ci/guard-inputs.tsv`, `scripts/ci/guard-inputs.d/*.tsv` and `internal/testutil/sqlitetest/driver_import_allowlist.tsv` are exempt (their readers are selected by rule 2/3 or run by `repo-guards`; `DATA_EXEMPT_EXACT` in the script says how). Pinned by `select_affected_test.go`. |
| `run-guards.sh` | CI (`ci.yml`: repo-guards, on every pull_request and on a selected merge_group run) | Every repo-wide guard, whatever the entry touches: the named guards (`*Guard`/`*Sweep`/`*Completeness`/`TestEvery*`/`TestNoRaw*`) and every source-scanning test in the root module, plus `global-guards.txt`. |
| `global-guards.txt` | `run-guards.sh` | The global guard package list, and the single source of it: the coordinator preflight (`~/proj/prompts/bin/preflight.sh`) reads it from the repo (the coordinator side is switched over after merge), so edit it only here. Every entry must exist as a directory; `global_guards_test.go` fails the PR on a typo, as `run-guards.sh` would fail the queue. |
| `run-enforce-guards.sh` | `make enforce-touched-guards` (a workflow step is proposed in the GUARD-ENFORCE-CI-1 report; report-only until `ENFORCE_PR_GUARDS_MODE=block`) | On a pull request, runs with `KEYORIX_GUARD_ROLLOUT=enforce` the `docs/guard-rollout.d` guards whose package holds a touched guard-like `_test.go` file, a touched `_test.go` file that defines no test (a helper or a `register...()` exemption-entry file), a deleted `_test.go` file (an entry or helper may be gone), or a touched row (cli/ runs as its own module, `GOWORK=off`), so a PR that adds or widens a report-only guard cannot be red in enforce on its own tree and show green. Nothing is selected for a production-only change (the contract keeps that report-only on a PR). A planned test that did not run counts as red. `--plan` prints the selection, `--self-test` proves it (`TestRunEnforceGuardsSelfTest`). |
| `run-input-guards.sh` | CI (`ci.yml`: docs-guards, every pull_request and merge_group run) | The guard tests whose non-Go inputs a change touched: every Go job skips a docs_only/web_only/go_unaffected/operator_only change, so a guard reading a Markdown file, `web/nginx.conf`, a script or `operator/` code runs here (#3616). Selects from `guard-inputs.tsv` via `guardinputs`; an unreadable change list runs every mapped guard. |
| `guard-inputs.tsv` + `guard-inputs.d/` | `run-input-guards.sh` | Guard test file -> the repo paths it reads (input globs, plus reviewed `!globs` it does not read). Dual-read: the legacy `guard-inputs.tsv` plus one-row fragments in `guard-inputs.d/`; **a new guard adds ONE fragment `guard-inputs.d/<test path with / as __>.tsv`, never a line in the legacy file** (see `guard-inputs.d/README.md`). `guardinputs/guardinputs_test.go` fails a PR that adds a guard reading a path whose change alone runs none of its tests, and prints the fragment name and the globs to add: it runs ci.yml's real `changes` step for every such path and evaluates the jobs' own `if:` conditions. |
| `check-weights-drift.py` (+ `logs-to-timings.py`, `weights_layout.py`) | nothing yet (report-only; run locally or by a nightly job on main) | Weights-drift check: from a per-test `timings.tsv` (package, test, seconds, leg; `logs-to-timings.py --log faultops-4=<verbose job log> ...` makes it) and `scripts/ci-test-weights.tsv`, warns on Rule A (a test above 60 s with no explicit row in a sharded package) and Rule B (a shard above 1.30 x the median shard; "dominated by <test>: split the test" when the file already knows the heavy test). Shard layout is the repo's own `weighted_shard_assignment` (called through bash). Always exit 0 (`--strict` for the later flip). Calibrated on verbose runs 42522635702 and 42586426128 in `testdata/weights-drift/`; `weights_drift_unittest.py` via `TestWeightsDriftUnit`. Blind spots are in the script header. |
| `stale-values.py` | nothing yet (report-only; run locally: `python3 scripts/ci/stale-values.py --base origin/main`) | Stale-old-value detector (STALE-VALUES-1): finds changed lines where only a number differs, greps the head tree for the OLD number in `*.md *.go *.sh *.tsv *.yaml *.yml` the PR did not touch (skips `changelog.d`, `CHANGELOG.md`, `docs/adr*`) and keeps a match only when its line shares at least two 4+ letter words with the changed line. Prints a PR-comment-ready Markdown list; always exit 0 (`--fail-on-hits` for the later flip), exit 2 is a tool failure. A heuristic with some noise (ledger rows sharing generic words); blind spots are in the script header. `stale_values_unittest.py` via `TestStaleValuesUnit`. Posting it as a PR comment needs a `.github` job and is not wired. |
| `stress-changed-tests.py` | `make stress-changed-tests` (report-only, no CI job; same as `python3 scripts/ci/stress-changed-tests.py --base origin/main --run --race`) | Stress run of the Go tests a PR adds or changes (STRESS-CHANGED-1): maps the diff's added/changed lines of `*_test.go` to top-level `Test*`/`Fuzz*` functions (a new file selects all) and runs `go test -count=5 -cpu 1,2 -run '^(A\|B)$'` per package, so a flaky new test shows in the PR and not in the merge queue. Markdown report on stdout, exit 0 whatever the result (`--fail-on-hits` for the later flip), exit 2 is a tool failure; over `--max-tests` (40) it lists and does not run. Does not see build-tagged tests, changed helpers or Postgres-only tests. `stress_changed_tests_unittest.py` via `TestStressChangedTestsUnit`. Wiring it as a `pull_request` job needs a `.github` change and is not wired. |
| `failfast-cancel.sh` | CI (`failfast-cancel.yml`, called by `ci.yml`'s `failfast-*` jobs on merge_group) | Merge-queue fail fast: after a job whose failure already fails the round, cancels every run still queued or in progress for that merge-group commit (ci.yml, CodeQL, ...), its own run last. Never touches another commit's runs and never fails its caller. Pinned by `failfast_cancel_test.go` against a recorded API response. |
| `check-no-attribution.sh` | CI (`no-attribution.yml`, on pull_request and merge_group), `.githooks/commit-msg` | Fails when a commit message in the PR range, the PR title or the PR body carries AI-assistant attribution (co-author or session trailers, "generated with" footers; `--patterns` lists them). Only messages and PR text are checked, never file contents. Offline tests: `check-no-attribution-test.sh` (also run by the workflow and by `no_attribution_test.go`). |
| `check-growth-guards.sh` (+ `growth_measure.py`) | `make check-growth` (locally; not yet wired into `ci.yml`) | Architecture-growth guard: fails when a package under `internal/` or `server/` is over its own row in `growth-ceilings.tsv` plus `growth-ceilings.d/*.tsv` (one fragment per package; a package in two places fails) (non-test `.go` files or transitive dependents in the module; a package without a row gets the `*default` row), naming the package, the value, the ceiling and how to raise it (new number and a new reason; `--ratchet [REF]` fails a raise whose reason is unchanged). `--print` shows the worst packages, `--self-test` proves it fires. Baseline and reasoning: `docs/design/architecture-growth-baseline.md`. |
| `check-no-new-ledger.sh` | `make check-growth` (locally; not yet wired into `ci.yml`) | Warn-only (always exit 0): flags an existing ledger-shaped file (md/tsv/txt/conf/json/yaml/yml/csv/toml, not in the auto-resolve list) that a diff only appends to, more than 50 lines with none removed, and points at per-item fragments. `LEDGER_MAX_APPEND` overrides 50; `--self-test` proves it. Threshold evidence: `docs/design/architecture-growth-baseline.md`. |
| `install-gosec.sh` | CI (`ci.yml`: static-analysis, operator, cli, migrate) | Installs gosec in a throwaway module that also requires a newer `golang.org/x/tools`, so MVS picks that instead of gosec's own (older) requirement -- see the script header for why. |
| `check-tool-versions.sh` (+ `tool-versions.env`) | Go suite (`tool_versions_test.go`: `TestToolVersionsGuard` in repo-guards, and docs-guards whenever a workflow or the env file changes) | Drift check: fails when a workflow pins a tool listed in `tool-versions.env` at a different version, when a listed tool is no longer pinned in any workflow, or when a pin goes through a variable it cannot follow. Exits 2, never green, on an env file or `KEY:` entry it cannot parse. The pin shapes it recognises are listed in its header; a pin written another way is not seen. To bump a tool, change the env file and the workflow pin in the same PR. Offline tests: `check-tool-versions-test.sh` (`TestToolVersionsCheckScript`). |
| `vacuum-pin-bump.py` (+ `vacuum_pin_bump_unittest.py`, `testdata/vacuum-pin-bump/`) | by hand or a scheduler outside the repo (not wired into `.github`; tests via `TestVacuumPinBumpUnit`) | Prepares a bump of `devtools/vacuum/VACUUM.pin`: reads the latest vacuum release, refuses a draft, prerelease, downgrade or a release younger than 7 days, cross-checks `checksums.txt` against the release asset digests, rewrites the version and per-platform hashes in place and prints the diff. Opens no PR. `--dry-run`, `--version X.Y.Z`; `--from-file` (a saved release) and `--now` are for the offline tests. Procedure: `devtools/vacuum/README.md`. |
| `vacuum-install-selftest.sh` | Go suite (`TestVacuumInstallerRefusalSelfTestGuard`, also in repo-guards) | Offline calibration of `devtools/vacuum/install.sh` against a `file://` release: a corrupted cache entry is deleted and downloaded again once; a wrong hash, a fresh download that also mismatches, a missing os/arch line, a duplicate key, whitespace or quotes in a pin line, an unknown key and a binary reporting another version all exit 1 with nothing installed. |
| `tool_module_guard_test.go` | repo-guards (`TestNoToolModuleInGoModGuard`) | Fails when any `go.mod` or `go.work` requires, replaces or lists as a tool a CI tool module (`github.com/daveshanley/*`, `github.com/pb33f/*`): vacuum runs as a pinned binary, never as a Go dependency (#4649). Report-only until its `docs/guard-rollout.d` row is deleted. |
| `fuzzplan/` | `ci.yml` (`fuzz-plan` job, which feeds the `fuzz` shards and the `fuzz-changed` check) | Lists a package's fuzz targets without compiling its tests (`list`, `go list -find` + the cmd/go rule) and packs a plan into shards so a package is compiled on as few runners as balance allows (`pack`). Never changes the set of targets planned. Weights are measured medians; a wrong weight only skews balance. |
| `retry-net.sh` | CI (`ci.yml`: licenses) | Runs a command and retries it (max 3 attempts, back-off) only when it failed on a transient network error from a remote proxy or registry (proxy.golang.org, Docker Hub); never on a go.sum mismatch or any other failure. Pinned by `retry_net_test.go` against real queue failure lines (`testdata/retry-net`). |
| `coverage-scope.sh` (+ `coverage-scope-test.sh`) | CI (`ci.yml`: build-and-test, the coverage floor steps), Go suite (`TestCoverageScopeScript`) | Splits the coverage profile by whether a package is linked into a shipped binary (`go list -deps` of the Makefile's shipped builds): the 80% floor holds shipped code, a lower 60% floor holds dev-only code (fuzz tooling, `scripts/`, `tools/`, test fakes). A new tool is dev-only on day one; no list to maintain. |
| `kubeconform.sh` (+ `kubeconform-schemas/`, `kubeconform_test.go`) | `make helm-schema-check` (offline); the `helm-chart` job in `ci.yml` still runs `./kubeconform` directly (`.github/**` is outside RC-PATH-TAILS-1), and `TestKubeconformSh*` run it offline | `kubeconform` with the chart's Kubernetes schemas read from `kubeconform-schemas/` first, then the default remote location; `KUBECONFORM_OFFLINE=1` has no remote location, so a kind without a vendored schema FAILS. Why: the scheduled run of 2026-12-25 failed on the schema download (9 of 17 resources), after kubeconform's own 3 retries. Hashes of the vendored files and how to add a kind: `kubeconform-schemas/README.md`. |

## Coverage floor on selected merge-queue runs

A selected merge-queue run does not compute the coverage floor: its skipped
legs produce no profile and its partial `root-N` legs cover a subset. A
coverage drop is therefore caught by the nightly full run on `main`, not by the
queue; the nightly failure issue names "coverage floor" as a possible cause
when `build-and-test` fails.

## precheck-open-prs.sh

Two PRs passed their own CI and then failed in the merge queue. The queue
tests against today's `main`, and the PR's own CI did not:

- **#2641**: after an audit API change landed on `main`, a benchmark the
  PR added ignored the new `error` return, so errcheck failed.
- **#2559**: a Postgres-only test asserted log text that the PR's own
  refactor had changed. Only the PG leg runs that test.

```sh
# one PR number per line; blank lines and '#' comments are ignored
printf '2641\n2559\n' | scripts/ci/precheck-open-prs.sh
scripts/ci/precheck-open-prs.sh --quick < prs.txt   # test-compile changed pkgs only

# lint must be the exact version CI pins (read from ci.yml); otherwise SKIP
GOTOOLCHAIN=go1.27.0 GOBIN=$HOME/bin go install \
  github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2
GOLANGCI_LINT=$HOME/bin/golangci-lint scripts/ci/precheck-open-prs.sh < prs.txt

# the #2559 class: also run the changed packages' tests against Postgres
KEYORIX_TEST_PG_DSN='host=localhost port=5432 dbname=keyorix user=keyorix sslmode=disable password=…' \
  scripts/ci/precheck-open-prs.sh < prs.txt

scripts/ci/precheck-open-prs.sh --self-test         # red/green proof, no network
```

Example output:

```
PR     rebase    build  vet    lint                test-compile  pg       overall
2641   ok        ok     ok     FAIL                ok            not-run  FAIL
2559   ok        ok     ok     ok                  ok            FAIL     FAIL
2682   ok        n/a    n/a    n/a                 n/a           not-run  OK
```

A check that did not run never shows as `ok`. A missing or wrong-version
golangci-lint shows as `SKIP(lint-missing)` or `SKIP(lint-version)` and
makes that PR's overall verdict `INCOMPLETE`. Exit codes: `0` when every PR
is OK, `1` when any PR fails or conflicts, `2` when nothing failed but
something was skipped. Without a DSN the pg column shows `not-run`, which
is expected for this opt-in check and does not make the run incomplete.

The script never moves your checkout or any branch. Each PR is checked on a
detached HEAD in a `mktemp -d` worktree, and that worktree is removed on
exit or Ctrl-C. The script header covers the full method: how changed
packages map to the repo's several Go modules, why a replay conflict falls
back to a 3-way merge, how the test-compile timing was measured, and how it
relates to `scripts/git-write-guard.sh`.

## footprint-check.sh: the edge footprint tripwire

`scripts/ci/footprint-check.sh` keeps the edge advantage (small, light) from
regressing silently. It compares the release server binary, the CLI binary and
the idle peak RSS of a secure-baseline SQLite server (healthy, 30 s idle, run
3 times, the maximum is compared) with the limits in
`scripts/ci/footprint-budget.json`, and exits 1 with "current vs budget" for
every metric over its limit. Size limits are the measured value plus 10%, the
RSS limit the measured value plus 25% (the headroom absorbs run-to-run noise).

```
scripts/ci/footprint-check.sh                      # host platform: sizes + RSS
scripts/ci/footprint-check.sh --platform linux/arm64 --skip-rss   # cross-built sizes
scripts/ci/footprint-check.sh --print              # current values + suggested limits
scripts/ci/footprint-check.sh --self-test          # red/green proof the check fires
```

A missing size budget fails (fail closed). A `null` RSS budget (no baseline
measured on that platform yet) skips with a message, or fails under
`--require-rss`. RSS is only measured for the host platform. When growth is
intended, raise the limit in the PR that causes it and say why. It is
on-demand/nightly, not a merge-queue gate. It complements
`scripts/edge/footprint.sh` (server only, per build profile, four platforms):
that one has the air-gapped profile and the ARM targets, this one adds the CLI,
the secure baseline, the multi-run RSS protocol and a self-test.
