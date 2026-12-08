# Git / PR conventions: long rationale and incidents

Moved verbatim from CLAUDE.md, section "Git / PR conventions". The one-line rules stay in CLAUDE.md.

- **PR numbers cited in ADRs below roughly #700 are frequently wrong — don't chase
  them.** Found 2026-09-07 (ADR corpus review, `keyorix-private/adversarial-review/
  ADR-CORPUS-REVIEW-2026-09-07.md`, Tier 1): spot-checking five PR citations in
  ADR-040/083/090 against the live GitHub API found every one resolves to an
  unrelated PR (#452, #517, #519, #527, #528, #530 all land in a 2026-06/07
  SSO/SAML/Helm-chart hardening batch, none related to the storage-layer refactors
  the ADRs cite them for). **This is a citation-accuracy defect, not a
  security-property defect** — every mechanism these citations attach to
  (`TransitionMachineIdentityState`, `CreateSecretDependencyExclusive`,
  `TransitionSecretStatus`, the RemoteStorage login-attempt no-op) was independently
  confirmed to exist in code and work as described; only the PR numbers are wrong.
  Recent citations (spot-checked: #1779, #1573, #1636) all resolve correctly, so
  this is bounded to references below roughly #700, not a repo-wide pattern.
  **Do not attempt to repair these citations** — the batch is old enough, and the
  mechanisms are independently verified anyway, that hunting down the real PR
  numbers is pure effort with no safety payoff. If you're reading an ADR and a cited
  PR number doesn't check out, this is why — verify the mechanism in code directly,
  not by chasing the citation.

- **A merge badge is not a merge — but `--is-ancestor <branch> origin/main` is not
  the fix either.** GitHub can report a PR as "Merged" while its branch was actually
  merged into a PREVIOUS PR's feature branch, never into `main` — a chain of
  branch-into-branch merges can make every PR in the chain show "Merged" with none of
  them ever reaching `main`. Found 2026-08-25: PRs #1563–#1566 all showed "Merged" on
  GitHub; none were ancestors of `origin/main`. **That check is unsound as a general
  rule, not just in this one case**: this repo squash-merges every PR, which mints a
  brand-new commit SHA, so a correctly-landed branch's own pre-squash commits are
  NEVER ancestors of that squash commit either — `--is-ancestor <branch> origin/main`
  returns false unconditionally, for every PR, landed or not. A check that always
  fails is exactly as uninformative as one that always passes, and worse, because it
  looks like evidence. The actual check: `gh pr view <N> --json baseRefName` (a PR
  based on a feature branch, not `main`, did not reach `main` no matter what its
  reported state says) plus `git diff <branch> origin/main --stat` (empty means the
  content is already there). Guard closures on artifacts present in the tree (a
  marker: a test that must exist, a symbol that must exist or must be absent), or on
  the baseRefName+diff check above — never on `--is-ancestor` across a squash
  boundary. Checking `--is-ancestor <sha> HEAD` for one already-resolved commit SHA
  against your own branch's own live history is a different, sound question (is this
  specific object included) — the unsound case is specifically a whole branch tip
  checked against a squash-merge target. **This is a post-hoc verification
  practice, not a gate** — it only catches the mistake after the fact, by
  re-reading a specific PR someone already suspects is wrong. It recurred
  (#1594, docs/adr-089-mfa-purge-relay-deletion.md: merged into an
  already-squashed base branch, never reached `main`) because a written
  practice that has failed twice is a note, not a safeguard. The preventive
  gate is `.github/workflows/ci.yml`'s `base-branch-check` job: it fails a
  PR outright if its base is not `main`, unless explicitly labeled
  `stacked-pr`. Prefer fixing this class of mistake at merge time, not by
  writing down one more sentence to remember to check.

- **An agent's last act before finishing is to commit and push its branch** —
  alongside "start in a worktree" and "run tests in the foreground." Found
  2026-09-07: a worktree with real, uncommitted single-use-grant follow-up
  work sat unpushed and un-flagged until a `git worktree remove` attempt
  happened to fail on it; a separate worktree's own commit landed on an
  `worktree-agent-*` branch, not the shared branch it was meant to reconcile
  onto, and was only confirmed safe by tracing it to an already-merged PR
  after the fact. Removal is only safe to make routine (see
  `scripts/worktree-branch-health.sh`, run at session start for uncommitted/
  unpushed work and on demand for the full stranded/duplicate-branch sweep)
  once every agent's own last step already got its work to a remote ref —
  don't rely on detection to catch what creation should have prevented.

- **One session with write access per repository at a time. Others read, or
  work in a separate `git clone` — not a worktree off the shared tree.**
  Found 2026-09-07: two sessions in this exact repo raced each other's
  branch checkouts in the shared main checkout (`git branch --show-current`
  returned a different branch across two consecutive commands, seconds
  apart), one session's own accidental test commit landed on whatever branch
  a *different* session happened to have checked out at that instant, and a
  background daemon session committed directly over another session's
  in-progress ADR draft, self-assigning "Accepted" status that was never
  actually ratified. Worktrees do **not** isolate against this — they share
  one `.git`, and this incident was specifically about HEAD moving inside
  that shared state, not about worktree-vs-worktree collisions. Enforced by
  `scripts/git-write-guard.sh`: a lock file at `$(git rev-parse
  --git-common-dir)/write-lock.json` (shared by a main checkout and all its
  worktrees; distinct for a separate clone by construction), claimed/
  refreshed by `SessionStart` and by every HEAD-moving git subcommand
  (`commit`/`checkout`/`switch`/`rebase`/`merge`/`reset`/`cherry-pick`/
  `revert`/`pull`/`worktree add`/`worktree remove`), timestamp-stale after
  3 hours (widened from an initial 20 minutes after confirming the lock only
  refreshes on a gated command, not on a timer or ordinary work, and agents
  here routinely run 40-80 minutes between them) rather than requiring PID
  liveness (no persistent PID exists to check from inside a short-lived
  hook). Read-only git commands (`status`/`log`/`diff`/`show`/etc.) are
  never gated; `git reset --`/`git checkout --` pathspec forms are exempt
  even though the bare subcommand is guarded, since they never move HEAD.
  Respects `-C <path>` in the command being gated.

- **Changelog: add a `changelog.d/` fragment, never edit `CHANGELOG.md`.** One file
  per PR, `changelog.d/<PR-number>-<slug>.md` (or `<branch-slug>.md` before the PR
  number exists), containing `### <Section>` heading(s) and the bullets exactly as they
  would have appeared under "Unreleased". Format and sections: `changelog.d/README.md`;
  `scripts/changelog-assemble.sh --check` validates. The maintainer assembles fragments
  into `CHANGELOG.md` at release (`RELEASING.md`). Editing `CHANGELOG.md` directly
  reintroduces the merge-main conflict churn this removed.

- **Docs: a feature or fix PR never edits `docs/CONFIGURATION.md` or `docs/UPGRADING.md`.**
  A new config key is documented in `docs/configuration.d/<key with dots as __>.md`
  (one file per key) and the upgrade note in `docs/upgrading.d/<slug>.md` (unnumbered
  `## <title>` heading; the section number is assigned when it is folded). Only a
  dedicated documentation PR, on a branch named `docs/fold-*` or `docs/consolidate-*`,
  edits the two flat files directly: it runs `scripts/docs/fold-fragments.sh` (one
  command: appends each fragment into its section, deletes the fragment files), then
  `go test ./internal/docsdrift/`. These two files were the 1st and 3rd most overlapped
  files in the merge queue (61 and 57 edits in 30 days) while the fragment readers sat
  unused. What stays in the flat files by design: the renamed-settings/alias table in
  `CONFIGURATION.md` (it lists renames, not new keys; its tests read the flat table) and
  every existing section's text. A wording correction or behaviour change to an
  EXISTING section is not a fragment (the readers only accept a fragment that documents
  a new, not-yet-documented key): put the operator-visible part in an `upgrading.d/`
  note and leave the section edit to the next fold PR. If a guard forces an edit to
  existing flat text, stop and ask rather than editing it from a feature PR. Naming
  and the reader's checks: `docs/configuration.d/README.md`, `docs/upgrading.d/README.md`.
