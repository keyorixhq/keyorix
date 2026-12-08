# Shared ledgers and test registry tables

Moved verbatim from CLAUDE.md, sections "Shared ledgers: new rows go in `<name>.d/`" and "Test registry tables: one file per entry, never append to a shared list".

## Shared ledgers: new rows go in `<name>.d/`

`docs/adr-conformance-enforced.tsv`, `docs/review-coverage.tsv` and
`docs/check-then-act-lock-exempt.tsv` are dual-read: their readers
(`scripts/check-adr-conformance.sh`, `scripts/check-review-coverage.sh`,
`TestCheckThenActLockGuard_UnlockedSecurityCheck`) read the flat file PLUS
every one-row `*.tsv` fragment in the sibling `<name>.d/` directory, and fail
on a duplicate key involving a fragment. **Add a new row as a new fragment
file (`docs/<name>.d/<key>.tsv`, naming in that directory's `README.md`), never
by appending to the flat file** — appends to one shared file were the main
reason approved PRs fell out of the merge queue on 2026-10-03/04. Existing
rows stay in the flat files until the coordinator runs
`scripts/ledgers/migrate-to-fragments.sh` in a quiet window; don't run it on a
feature branch. `docs/security-closures.tsv` is different: it is no longer
committed at all, only built from `docs/security-closures.d/` on demand (see
"Closing a security fix" above).

## Test registry tables: one file per entry, never append to a shared list

The exemption/guard tables that every fuzzer or security PR used to append to are
filled by **one test file per row**, each calling a `register…` function from
`init()`. **To add a row, add a new file** — never edit the table's declaration
(those literals are empty on purpose) and never append to a shared list.

- `server/faultops`: `knownOpenTolerances`, `opScopedBestEffortTables`,
  `effectThenErrorExtraExclusions`, `bestEffortTables`, `nonLoadBearingAuthzReadExceptions`,
  `multiStepAmbiguousCommitExceptions`, `oracleAByDesignErrors`, `toleranceDeadPendingTriage`,
  `toleranceStalenessUndrivable`. File names and register functions:
  `server/faultops/REGISTRY-ENTRIES.md`.
- `internal/core`: `mfaStepUpPurposeAllowlist`, the `FuzzCrossReplicaInvariants` seeds
  (`g4FuzzSeedPrograms`), `pendingSeedFix`; new `TestCTAReview_*` tests go in their own
  `cta_review_<name>_postgres_test.go`. See `internal/core/REGISTRY-ENTRIES.md`.

The registries keep order deterministic (sorted by registered name) and panic at
package init on a duplicate name/key. When a PR you are rebasing still appends to one
of the old literals, move the row into its own file (the conflict is then gone).
Not covered: `FuzzCrossReplicaInvariants`' numbered op-kind `switch` / `g4NumOpKinds`
(kind numbers are part of the fuzz corpus encoding, so two PRs adding "the next kind"
still collide on the number itself).
