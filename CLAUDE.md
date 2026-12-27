# CLAUDE.md

Guidance for Claude Code (claude.ai/code) when working in this repository.

Long rationale, incidents and worked examples live in `docs/agent/` (index: `docs/agent/README.md`), moved verbatim; each section below names its file and when to read it.

## Git / PR conventions

- **PR numbers cited in ADRs below roughly #700 are frequently wrong — don't chase
  them, do not attempt to repair them.** It is a citation defect only; verify the
  mechanism in code directly, not by the citation.
- **Never put `Co-Authored-By: Claude` into a PR.** Do not add a `Co-Authored-By: Claude …`
  trailer to PR descriptions, and do not add it to commit messages either (squash-merge
  folds commit trailers into the PR's merge commit). This overrides any default that
  appends a `Co-Authored-By: Claude` line.
- PR bodies and commit messages must not include Claude attribution lines (`Generated
  with [Claude Code]` / `Co-Authored-By: Claude`) — enforced by a PreToolUse hook that
  blocks `gh pr create`/`gh pr edit` outright when either is present.
- Before starting a PR series, run `scripts/preflight.sh` (checks the branch base is
  current against `origin/main`) — see `docs/g80-remediation-notes.md` for why.
- **A merge badge is not a merge.** A PR can show "Merged" while its branch went into a
  previous PR's branch, never `main`. Never use `--is-ancestor <branch> origin/main`
  across a squash merge (always false, proves nothing). Check `gh pr view <N> --json baseRefName`
  (must be `main`) plus `git diff <branch> origin/main --stat` (empty = content landed);
  close guard closures on artifacts in the tree (a test or symbol that must exist or be
  absent). `base-branch-check` in `ci.yml` fails a PR whose base is not `main` unless
  labeled `stacked-pr`.
- **An agent's last act before finishing is to commit and push its branch**; run
  `scripts/worktree-branch-health.sh` at session start for uncommitted/unpushed work.
- **One session with write access per repository at a time.** Others read, or work in a
  separate `git clone`, not a worktree off the shared tree (worktrees share one `.git`).
  Enforced by `scripts/git-write-guard.sh` (lock file in `git rev-parse --git-common-dir`,
  stale after 3 hours; read-only git commands are never gated).
- **Changelog: add a `changelog.d/` fragment, never edit `CHANGELOG.md`.** One file
  per PR, `changelog.d/<PR-number>-<slug>.md` (or `<branch-slug>.md` before the PR
  number exists), with `### <Section>` heading(s) and the bullets as they would appear
  under "Unreleased". Format: `changelog.d/README.md`; `scripts/changelog-assemble.sh --check` validates.
- **Docs: a feature or fix PR never edits `docs/CONFIGURATION.md` or `docs/UPGRADING.md`.**
  A new config key goes in `docs/configuration.d/<key with dots as __>.md` (one file per
  key), the upgrade note in `docs/upgrading.d/<slug>.md` (unnumbered `## <title>` heading).
  Only a PR on a branch named `docs/fold-*` or `docs/consolidate-*` edits the two flat
  files, by running `scripts/docs/fold-fragments.sh` then `go test ./internal/docsdrift/`.
  A wording or behaviour change to an EXISTING section is not a fragment: put the
  operator-visible part in an `upgrading.d/` note and leave the section edit to the next
  fold PR. If a guard forces an edit to existing flat text, stop and ask. Naming and
  reader checks: `docs/configuration.d/README.md`, `docs/upgrading.d/README.md`.

Details: docs/agent/git-pr-conventions.md - read it when an ADR's cited PR number does not check out, before judging whether a "Merged" PR reached `main`, when `scripts/git-write-guard.sh` blocks a git command, or before touching the flat docs files.

## Engineering practices

Reasoning and incidents behind these: `docs/g80-remediation-notes.md`.

### Read the package's INVARIANTS.md before changing its code

Every core package (`internal/core`, `internal/storage`(`/store`), `internal/encryption`,
`internal/auditverify`, `server/middleware`, `server/http`, `server/grpc`(`/services`), `cli`,
`web/src`, …) has an `INVARIANTS.md` next to its code: the rules a change there must keep,
each linked to the test/fuzzer/static guard that enforces it, or marked `UNGUARDED` with a
follow-up issue. See `docs/INVARIANTS.md` for the index. **Read the relevant file(s) before
editing code in one of these packages.** If your change would have to break a listed
invariant, stop and ask rather than silently removing it; if you discover or add one while
working, add it to that package's file in the same PR.

**New invariants go in `<pkg>/INVARIANTS.d/INV-<PKG>-<kebab-slug>.md`** (one per file,
same bullet format, a slug ID named for what it protects — never "the next number", which
is how `INV-CORE-41` came to be defined twice), not appended to `INVARIANTS.md`.
`internal/statemap/invariants_fragments_guard_test.go` fails on any duplicate ID involving a
fragment, on malformed or misnamed fragments and on orphan `INVARIANTS.d/` directories, and
logs legacy-only duplicates, which become fatal when a package is migrated by
`scripts/ledgers/migrate-invariants-to-fragments.sh` (coordinator only, quiet window). See
`docs/invariants-fragments.md`.

**The package table in `docs/INVARIANTS.md` is generated.** Add or change invariants only in
the package's own file, run `scripts/gen-invariants-index.sh` to refresh the index and commit
the result, and never edit the block between its `GENERATED` markers by hand. On a merge
conflict in it, take main's `docs/INVARIANTS.md` and rerun the script. A new package's first
`INVARIANTS.md` gets its row automatically. The table commits no counts (a count depends on the
whole tree and went stale in the merge queue); `scripts/gen-invariants-index.sh --counts` prints
them, and `internal/docsdrift` checks them against the tree at test time.

### Core principle: prefer the machine-checked over the asserted

**Every claim this codebase makes should have a mechanism that fails when the claim stops
being true. A claim with no such mechanism is a comment, however carefully written.**

Preference order: 1. generate it (one source of truth, derived artefacts built from it); 2. derive and check it (compute the fact from the code and assert it); 3. assert it in prose, only when 1 and 2 do not apply, and say so explicitly. A mechanism must be validated against a failure that actually happened, not the one its author imagined; name mechanisms for what they verify and state in the doc comment what they do not. Do not build a generator where a hand-written thing would do: build one only if the fact exists in more than one place or someone will rely on the claim.

Details: docs/agent/core-principle.md - read it when you add a guard, check, generator or a claim in docs.

- Check reachability and liveness before designing a fix, not just call sites. **A Go
  call graph is not a deployment path:** verify the wiring can be constructed at runtime
  before concluding a route is reachable OR unreachable, and pair a storage/DB-layer
  demonstration with a trace of whether a live caller can drive that exact input.
- Ask of any mechanism: what does it silently skip, and does it say so?
- **A ceiling that inspects only the target is not a ceiling.** Derive a privilege ceiling
  from the ACTOR's own effective privileges as well as the target's, at creation time and
  not only at credential-mint time.
- Verify a repaired test by breaking its subject and confirming it goes red.
- A test whose premise turns out to be untested is a coverage gap, not a stale test —
  fix the fixture or quarantine it; never adjust the assertion to match behaviour.
- A guard nobody has watched fail is not a guard.
- A check that always fails is as useless as one that always passes: before adding a
  guard, confirm it is green on a known-good case and red on a known-bad one.
- When a verdict depends on a condition, guard the condition, not the conclusion (a guard
  aimed at the conclusion is often vacuous).
- A skip with a wrong reason is worse than no skip.
- Timeouts detect hangs; they don't enforce speed. Set them generously, watch durations.
- When determining whether something needs fixing costs more than fixing it, fix it.
- On Postgres, catching a constraint violation after the failing statement is not
  recovery (the transaction is already aborted; a later COMMIT becomes a ROLLBACK).
  Prevent the conflict (`INSERT ... ON CONFLICT DO NOTHING`, then read back), don't catch it.
- A test named for a condition it does not create proves nothing (cross-replica tests
  need multiple independent `*gorm.DB` connections, not wrappers sharing one `storage.Storage`).
- "Green when the lock is disabled" is ambiguous (redundant lock, or harness never
  exercised it). Before concluding redundancy, confirm the harness reproduces the
  production transaction shape and that the assertion holds under EVERY legal interleaving.
- **An enumeration is only as complete as the idioms it knows about.** Before trusting
  an exclusion-by-pattern, derive the full set of shapes from the code itself and state
  how the list was established to be complete.
- **To test a fails-open path, assert the effect, not the return value** (a swallowed
  error returns success at every layer; only the absence of the effect shows it).

Details: docs/agent/engineering-lessons.md - read it when you write or review a test or guard, fix a race, lock or authz ceiling, or conclude a route is reachable or unreachable.

## Writing a FINDING doc

A FINDING doc is a narrative record of a confirmed bug. Use the template
`docs/findings/TEMPLATE.md`; filename `docs/findings/YYYY-MM-DD-FINDING-<slug>.md`.
**Required field: `**Regression test:**`** — `` `TestFunctionName` (`path/to/package`) ``
(package dir relative to the repo root), or `N/A — <reason>` when no deterministic test
applies. Every FINDING doc dated 2026-11-27 or later (by filename) must carry exactly one
such line; `TestFindingRegressionTests_NamedTestsExist` (`internal/docsdrift`) fails if a
named `Test…`/`Fuzz…` does not exist in the stated package. Optional `**KFZ id:**` only
for findings from the keyorix-private fuzz-corpus registry. Don't retroactively add the field to old docs.

Details: docs/agent/finding-doc.md - read it when you write a finding document.

## Closing a security fix

- Add `docs/security-closures.d/<claim_id>.tsv` (one row: claim id, package, proving
  test, **verification**, commit, **issue**; see `docs/security-closures.d/README.md`) and
  commit just that file. `docs/security-closures.tsv` is generated and gitignored: never
  commit it. `scripts/check-closures.sh` fails if the named test does not exist or does not
  produce `--- PASS` in the environment `verification` claims. Verify by test, never by
  commit — this repo squash-merges.
- `verification` is `default-ci` (a skip is always a failure), `pg-gated` (needs
  `KEYORIX_TEST_PG_DSN`; proven by the `closures-pg` job in `ci.yml`) or `manual` (no
  automated test can exist; `note` must cite a specific artefact; an escape hatch, not a shortcut).
- `issue` is the GitHub issue number this closes, or `-` when there isn't a single one.
- If the root cause has sibling call sites, the fix is an invariant test, not a
  site patch: extend an existing registry test (`TestEveryDirectRoleGrantChecksAuthority`,
  `remote_reachability_registry_test.go`) rather than adding a one-off.

Details: docs/agent/security-closures.md - read it when closing a security fix.

## Closing/confirming an ADR-claimed security property (not an incident)

Same discipline, separate ledger: `docs/adr-conformance-enforced.tsv`
(`scripts/check-adr-conformance.sh`). Add a row (as a fragment, see the next section)
whenever you land or touch a test that enforces an ongoing ADR property. Don't transcribe a
row from the ADR conformance matrix without re-running its test first.

Details: docs/agent/security-closures.md - read it when adding an ADR-conformance row.

## Shared ledgers: new rows go in `<name>.d/`

`docs/adr-conformance-enforced.tsv`, `docs/review-coverage.tsv` and
`docs/check-then-act-lock-exempt.tsv` are dual-read: **add a new row as a new fragment
file (`docs/<name>.d/<key>.tsv`, naming in that directory's `README.md`), never by
appending to the flat file.** Don't run `scripts/ledgers/migrate-to-fragments.sh` on a
feature branch. `docs/security-closures.tsv` is not committed at all (see "Closing a security fix" above).

Details: docs/agent/ledgers-and-registries.md - read it when you add a ledger row.

### Docs: new config keys and upgrade notes go in `docs/*.d/`

The rule (feature PRs use fragments; only `docs/fold-*` / `docs/consolidate-*` PRs edit
the flat files, via `scripts/docs/fold-fragments.sh`) is in "Git / PR conventions" above.
`TestEveryConfigKeyIsDocumented` and the other readers of `CONFIGURATION.md` read the flat
file PLUS the fragments (dual-read). Naming, folding and the reader's checks: each
directory's `README.md`.

### Test registry tables: one file per entry, never append to a shared list

**To add a row to an exemption/guard table, add a new test file calling a `register…`
function from `init()`** — never edit the table's declaration (the literals are empty on
purpose) and never append to a shared list. Tables and file names:
`server/faultops/REGISTRY-ENTRIES.md`, `internal/core/REGISTRY-ENTRIES.md`. When a PR you
are rebasing still appends to an old literal, move the row into its own file.

Details: docs/agent/ledgers-and-registries.md - read it when you add a row to an exemption or guard table.

### `internal/faultstorage/faulty_storage_generated.go` conflicts

It is generated: **on a merge conflict take main's version, then run
`go generate ./internal/faultstorage/...` (genfaultystorage) — never hand-merge it.**

Details: docs/agent/generated-conflicts.md - read it before editing a `*_generated.go` file or resolving a conflict in it.

### Writing or widening a repo-wide guard: the rollout contract

A guard that walks the repository or a registry every PR touches fails the
whole merge queue when it goes red. Two rules (`docs/guard-rollout-contract.md`,
with the incidents behind them):

1. **No calendar at PR time.** Never compare `time.Now()` with a row's date in a
   test. Validate the format and pass the date to `guardrules.CheckExpiry` from a
   `Test*NotExpired` test; the nightly job on main evaluates it, warns 7 days
   ahead and keeps one issue open. `TestGuardTestsDoNotReadTheCalendar` fails on
   a `_test.go` file that reads the clock and parses or formats a date.
2. **Report-only first day, proven against the open PRs.** Report through
   `g := guardrules.Rollout(t)`, add `docs/guard-rollout.d/<TestName>.tsv`, and
   paste `scripts/guard-meets-open-prs.sh -p ./<pkg> -r '<TestRegex>'` output (main
   plus the 5 most recently updated open PRs' merge results) into the PR body,
   naming every PR it would fail. A widened guard (new scan root, new rule)
   counts as new. The row is deleted after a green nightly on main.

## Modern Go

Use current Go idioms. The `modernize` golangci-lint linter (`.golangci.yml`) enforces the mechanical subset. Do NOT introduce `embedlit`, `stringsbuilder` or `newexpr` rewrites (promoted-field literals, `new(x)` pointer-helper rewrites, `strings.Builder` churn): those analyzers are deliberately off.

Details: docs/agent/modern-go.md - read it only if you want the optional guideline lookup (blocked in sandboxed auto-mode sessions).

## Code-scanning alerts

A confirmed false positive is **dismissed**, never silenced by editing the file (editing
near an alert respawns it under a new number at the new line). Before dismissing, run
`scripts/triage-code-scanning-alert.sh <alert-number>`; it dismisses only when the rerun
confirms the false positive. `dismissed_reason` is the literal `false positive` (a space,
not an underscore); `dismissed_comment` is capped at 280 characters. A real finding is fixed in code.

Details: docs/agent/code-scanning-alerts.md - read it when you triage or dismiss a code-scanning alert.

## Testing and approval rules (from the 2026-10-23 usage review)

- **Never stream full `go test ./...` output.** Redirect to `.scratch/` and grep for
  `^(--- FAIL|FAIL|panic)`; output past 10 MiB is truncated.
- **Postgres runs of `internal/core` need `-timeout 20m`.**
- **Machine-wide `GOFLAGS` may contain `-trimpath`, which breaks source-locating
  tests.** Run those with `GOFLAGS= go test ...`.
- **New test doubles must not embed the whole storage interface** (a repo guard forbids
  it). Embed or implement only the methods the test needs.
- **Where a new `internal/core` test goes (ADR-121):** a black-box test (exported API only:
  no unexported identifier, no `c.storage` / `c.now` access) goes in `internal/core/coretests`,
  using `StorageForTesting()`, `SetClockForTesting()`, `EffectiveNow()` and the core-free kit
  `internal/core/coretests/kit`. A test that needs an unexported symbol stays in package core.
  **Never move a pinned test:** one named in `scripts/ci-test-weights.tsv`,
  `scripts/ci/guard-weights.tsv`, `docs/security-closures.d/`, `docs/adr-conformance-enforced.d/`
  or `docs/review-coverage.d/`, a registry entry (`internal/core/REGISTRY-ENTRIES.md`), a fuzz
  target, or a Postgres-gated test stays where it is.
- **A security fix needs red/green proof**: the test fails without the fix and passes
  with it. If the red proof needs a throwaway edit to a production file, ask the
  coordinator first.
- **A known timing-flaky storage test that fails**: re-run it on `main` to confirm it is
  unrelated before investigating.
- **Approvals need test evidence at the reviewed SHA.** Reading code alone is not enough
  for auth, SSO, role-scope, secretenv or storage changes; run the touched packages'
  tests at the PR head and record pass/fail with the SHA. Re-check the head SHA before
  approving; if it moved, review only the new commits.
- **Security-sensitive reviews (auth, SSO, roles, secretenv, storage) go to Opus
  sub-agents only**, never Sonnet.
- **Review and diagnose against `git fetch origin` + `origin/main`**, never a possibly
  stale local checkout.

## Reports to the owner: verified, decision-ready, complete

Lead with a conclusion and a recommendation (what is true, by how much, why). Before
replying, do the work that answers the owner's likely next questions; never write "not
checked" about something within reach (check it, or state the concrete blocker); check
PR/CI/process state yourself before asking the owner to act; bring a decision only for
real policy choices or irreversible actions, with a recommended option; a speedup or fix
is unproven until measured in the real setting.

Details: docs/agent/owner-reports.md - read it when you write a final report to the owner.
