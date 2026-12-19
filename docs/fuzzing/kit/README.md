# Reusable fuzz kit: inventory and extraction

This is gap-analysis backlog item (C), the reusable fuzz kit: everything we built for
Keyorix fuzzing that a new Go project could take on day 1. It covers where each piece
lives, what ties it to Keyorix, and how hard it is to lift out. The first extraction
step is [`fuzzkit/stdkit`](../../../fuzzkit/stdkit/README.md). The companion pages are:

- [day-1-checklist.md](day-1-checklist.md): one-page playbook for a new project.
- [clusterfuzzlite.md](clusterfuzzlite.md): the ClusterFuzzLite proposal and recommendation.
- [dict.md](dict.md): `dict` / `dictgen` usage and the pre-registered measurement plan.

## Where the kit lives today

| Repository | Visibility | Kit content |
|---|---|---|
| `keyorixhq/keyorix` | public | Oracle helpers (`internal/fuzzutil/...`, `internal/canary`, `internal/testutil/schedfuzz`), the differential kit (`fuzzkit/diffkit`), `targets.d/` and its generator, the CI gates (`harness-acceptance.sh`, `diff-mutate`, `fuzzplan`, `testreach`, `reachgen`). |
| `keyorixhq/fuzz-harness` | public | The rig: `fuzz-runner.sh`, harvest, triage, the crasher pipeline, the pin and copy drift guards, and the `engine/` module. |
| `keyorixhq/fuzz-corpus` | private | Corpora and crashers only. It holds no kit code, and it must stay private (crashers are unfixed-defect reproducers). |

The gap analysis assumed the kit would move into fuzz-harness. This PR instead puts the
Go part next to the existing `fuzzkit` module in keyorix. That way the canonical sources
and the copy live in the same tree, and one test keeps them identical. That would not be
possible across two repositories.

## Inventory, ordered by value to a new project

Difficulty: **1** means it is standard library only (or one pinned x/ dependency) and can be
copied as is. **2** means it has a small Keyorix coupling (paths, env names, one helper)
that needs a parameter. **3** means it is tied to Keyorix storage, the server or its schema,
so you reuse the pattern, not the code.

| # | Piece | Lives in | Keyorix dependencies | Diff. | Status |
|---|---|---|---|---|---|
| 1 | Oracle runtime: `Guard` (panic plus hang budget), stall monitor, swarm (per-input feature subsets) | `internal/fuzzutil` (root) | none (stdlib) | 1 | **mirrored** → `stdkit/fuzzutil` |
| 2 | Target registry: `targets.d/<pkg>__<Fuzz>.conf` (`<pkg>\|<FuzzName>\|<fuzztime>`), `BUDGET.tsv` priority, generated `targets.conf` with a `--check` drift mode | `scripts/fuzzing/targets.d/`, `gen-targets-conf.sh` (52 lines) | repo paths only | 2 | not extracted (shell; schema extension below) |
| 3 | Rig runner: prebuilt-binary mode, crash reverify, heartbeat; harvest; triage; dead-man check | fuzz-harness `fuzz-runner.sh` (1381), `harvest-crashers.sh` (302), `fuzz-harness/scripts/triage-crasher.sh` (210), `crasher-health.sh` (81), `lib/exit-classify.sh` | Keyorix repo layout, corpus repo name, env names | 2 | not extracted (lives in a separate repo) |
| 4 | Differential runner with a verdict classifier | `fuzzkit/diffkit` | none (stdlib) | 1 | already a standalone module (`fuzzkit`) |
| 5 | Secret-canary kit: mint unique canaries, scan any output for them | `internal/canary` (matching engine), `internal/fuzzutil/canary` (mint and scan) | none (canary imports only `internal/canary`) | 1 | **mirrored** → `stdkit/canary`, `stdkit/internal/canary` |
| 6 | Sink specs plus taint tracking: which sink a tainted value may reach | `internal/fuzzutil/sinkspec`, `internal/fuzzutil/taint` | none (stdlib) | 1 | **mirrored** |
| 7 | Resource oracles: bounded work (CPU clock per input), complexity growth | `internal/fuzzutil/boundedwork`, `.../complexity` | none (`golang.org/x/sys/unix` for the CPU clock) | 1 | **mirrored** |
| 8 | Reach and coverage gate for new harnesses (seed replay, coverage floor) | `scripts/fuzzing/harness-acceptance.sh` (140) | `targets.conf` format, `go test` only | 2 | not extracted |
| 9 | Diff-scoped mutation gate (red-proofs the oracles a PR touches) | `scripts/mutation-testing/diff-mutate.sh`, `diff_mutate.py` (689) | path conventions, test-leg table | 2 | not extracted |
| 10 | Fuzz plan: which targets a diff affects (fuzz-changed tier) | `scripts/ci/fuzzplan` (342) | none in imports (stdlib); reads `targets.conf` and the repo layout | 2 | not extracted (a CI `main` with repo assumptions) |
| 11 | Deterministic seeded scheduler for concurrency harnesses | `internal/testutil/schedfuzz` | none (stdlib) | 1 | **mirrored** |
| 12 | Dictionary decoder and literal-harvesting generator | new in this PR | none | 1 | **new** → `stdkit/dict`, `stdkit/dictgen`, `stdkit/cmd/dictgen` |
| 13 | Hostile peer servers (JSON-tree mutation, goroutine census) | `internal/fuzzutil/hostile` (2718 lines incl. tests) | none in imports, **but** the census ignores the stall monitor by the symbol path `github.com/keyorixhq/keyorix/internal/fuzzutil.startStallMonitor.` | 1 | not mirrored: a copy would count the stdkit stall monitor as a leak; see LEFTOVERS |
| 14 | Pin and copy drift guards | `fuzz-harness/scripts/check-shared-pins.sh`, `sync-shared-pins.sh`, `sync-stall.sh` | repo names | 1 | not extracted (shell) |
| 15 | Reach-lead generator (where a harness should go) | `scripts/fuzzing/reachgen` | none in imports (`x/tools/go/packages`); Keyorix entry-point heuristics | 2 | not extracted |
| 16 | Resource guard composite | `internal/fuzzutil/resguard` | `fuzzutil`, `complexity`, `taint`, Keyorix `kdfmeter`; gorm, bcrypt | 2 | not extracted |
| 17 | Air-gap and egress oracles | `internal/fuzzutil/osairgap` (Linux; `testutil/srcpath`, x/sys), `.../egressref` (Keyorix `netutil`, x/net) | Keyorix helpers | 2 | not extracted |
| 18 | Grammar generators (XML, protobuf wire), library quirk catalogue | `internal/fuzzutil/grammar` (etree, protowire), `.../quirks` (jwt, go-mail, testify) | third-party deps, no Keyorix | 2 | not extracted (would pull dependencies into a stdlib-only module) |
| 19 | Static reach checker | `scripts/ci/testreach` (594) | `statemap`, `srcpath`, `server/http`, x/tools | 3 | pattern only |
| 20 | Metamorphic SQL, fault-injecting storage, crash-consistency hooks, DB-world fixture | `internal/storage/sqllogicfuzz`, `internal/faultstorage` (generated), `internal/encryption/rotation_crash_hooks.go`, `internal/testutil/fuzzworld` | Keyorix storage and gorm | 3 | pattern only |
| 21 | Fixed-point (idempotence) oracles | `libconformance/*_idempotent_fuzz_test.go` | test-only, library-specific | 3 | pattern only (a three-line idiom: `f(f(x)) == f(x)`) |
| 22 | Claude Code skills for the fuzz workflow | outside the repos (`~/.claude`) | none | n/a | out of scope for a code module |

How the list was established: `go list -f '{{.Imports}} {{.TestImports}} {{.XTestImports}}'`
over `./internal/fuzzutil/... ./internal/testutil/... ./internal/canary/...`, run on darwin
and on `GOOS=linux` (osairgap's imports exist only on Linux). Every package with no Keyorix
import was then checked for Keyorix *path literals*, which is how hostile's coupling (row
13) was found. Scripts were inventoried by reading `scripts/fuzzing`, `scripts/ci`,
`scripts/mutation-testing` and the fuzz-harness tree. Two things are not in the inventory:
StateEdge and the milestone predicates are not on main (A1 showed no benefit, and G3 is
session MILESTONE-PREDICATES-1).

### Schema the target registry still lacks (gap-analysis §4)

Today a `targets.d` row is `pkg|FuzzName|fuzztime`, plus a `BUDGET.tsv` priority. The
gap analysis asks for these fields per target: `trust_boundary`, `attacker`,
`impact_class`, `oracle_ids`, `known_open` and a reach floor. None of them exist yet.
Adding them is a format change to `gen-targets-conf.sh`, `fuzzplan` and the CI drift check
(`.github/workflows/ci.yml`). It belongs in its own PR and is listed under LEFTOVERS in the
session report.

## The extraction: `fuzzkit/stdkit`

`fuzzkit/stdkit` is a separate Go module (`github.com/keyorixhq/keyorix/fuzzkit/stdkit`,
whose only dependency is `golang.org/x/sys`, pinned to the root version). It holds rows 1,
5, 6, 7 and 11 as **generated copies**, plus the new `dict` and `dictgen` (row 12).

**Why copies and not a re-export.** The brief offered "the original package re-exports or
imports it so keyorix builds unchanged". A real import would need
`require ... / replace github.com/keyorixhq/keyorix/fuzzkit/stdkit => ./fuzzkit/stdkit` in
the root `go.mod`. We checked that locally: `go mod download` fails when a replaced
directory is missing. That would break three things:

- every root Dockerfile, which runs `COPY go.mod go.sum ./` and `go mod download` before `COPY . .`;
- `cli/go.mod`, which replaces the root with `../`;
- any consumer of a tagged keyorix version.

The alternative is to publish stdkit versions first. So the direction is reversed: the
Keyorix sources stay canonical, and the copies are generated.

- `internal/fuzzutil/stdkit_mirror_test.go` (`TestStdkitMirror`, root module) regenerates
  every copy in memory: it adds a "Code generated ... DO NOT EDIT." header and the licence
  placeholder, and rewrites the two canary import paths. It fails on a missing, stale or
  differing copy, and on any Keyorix path left in a copy, imports and string literals alike.
- Regenerate after editing a source with
  `go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit`.
- Nothing in the root module imports stdkit, so the keyorix build, its Dockerfiles and `cli/`
  are unchanged. The only root-module change in this PR is the new test file.
- fuzz-harness already uses this pattern: `sync-stall.sh` keeps `stall.go` copies identical.

**What stdkit must never contain:** `func Fuzz...`. CI's targets-drift check lists fuzz
functions per module (`cd fuzzkit && GOWORK=off go test -list '^Fuzz' ./...`), and that
excludes the nested stdkit module. A fuzz target added there would silently never run.
The one canary fuzz test (`cli_args_canary_fuzz_test.go`) is excluded from the mirror for
this reason, and because it exercises the Keyorix CLI.

**CI coverage of stdkit** needs a job that runs
`cd fuzzkit/stdkit && GOWORK=off go test ./...`, plus a Dependabot entry. Both are
`.github/**` changes. The YAML is in the PR body for an admin to apply.
`TestStdkitMirror` runs in the existing root-module catch-all test leg (`root-4`). That
covers every PR that touches a mirrored source, every push to main, and a PR that
hand-edits only a copy. For the last case, `scripts/ci/select-affected.py --changed
fuzzkit/stdkit/internal/canary/canary.go fuzzkit/stdkit/schedfuzz/schedfuzz.go` selects
`internal/fuzzutil` because its test names the copy directories. So drift is caught at PR
time today, without the new job. The new job adds the stdkit module's own tests, which
nothing runs yet: `dict` and `dictgen` exist only in stdkit.

**Licence (flag).** Keyorix is AGPL-3.0 and fuzz-harness is Apache-2.0. The licence for
the kit (LICENSE-1) has not been decided. Every stdkit file carries the placeholder
`SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending`, and nothing should be
published or copied into another project until the owner decides.

### Options not taken (recorded so the next step is cheap)

- **Re-export by import (option A).** This is the better end state once stdkit has tagged
  versions. It needs the root `go.mod` require (and a replace or published version), the
  Dockerfiles copying `fuzzkit/stdkit/go.mod` before `go mod download`, the `cli/go.mod`
  replace, and an e2e VM container check. That check is pending: the e2e VM is reserved by
  HEAD2HEAD-1.
- **Move to fuzz-harness.** Splitting canonical and copy across repositories loses the
  single drift test. The rig scripts (row 3) belong there; the Go helpers do not.
