Adds docs/findings/TEMPLATE.md, a CLAUDE.md section "Writing a FINDING doc", and TestFindingRegressionTests_NamedTestsExist (internal/docsdrift).

What the guard checks over docs/findings/*.md:
- every FINDING doc dated 2026-11-27 or later (filename prefix, lexical compare, no clock) carries exactly one `**Regression test:**` line; a FINDING doc with no date prefix fails closed. Older FINDING docs without the field are grandfathered: skipped and counted in the log (43 today). Three existing findings get the field added.
- a near-miss spelling of the field (`**Regression test**:`, no bold, plural) is an error, so a typo cannot pass as "no field".
- `N/A` needs a reason (`N/A — <reason>`).
- every `` `Name` (`pkg`) `` reference on the line (not only the first) names a `Test…` func taking `*testing.T` or a `Fuzz…` func taking `*testing.F`, declared at line start in a *.go file of that package directory; the path must stay inside the repo.

The guard reports through guardrules.Rollout, so it is report-only on PR and merge-queue runs; the row is docs/guard-rollout.d/TestFindingRegressionTests_NamedTestsExist.tsv (introduced_by #4784). A guard-inputs row (scripts/ci/guard-inputs.d/internal__docsdrift__finding_regression_test.go.tsv) makes docs-guards run it on docs-only FINDING PRs; without it a docs-only PR ran the guard nowhere before main. **This adds a file under scripts/ci/: needs Andrei's OK.**

**Review fixes (REVIEW-4784-DEEP-1)**
- M1: guard-inputs row added. `guardinputs select` for `docs/findings/x.md` now lists `TestFindingRegressionTests_NamedTestsExist` and `TestFindingRegressionCheckCatchesPlantedErrors` (before: neither).
- M2: field required for docs dated 2026-11-27+. Planted `docs/findings/2026-12-01-FINDING-probe.md` without the field, `KEYORIX_GUARD_ROLLOUT=enforce`: FAIL at this head, PASS at 04b1a604 (the old guard let it through). Probe removed: PASS.
- L1-L5: bare N/A rejected; only Test/Fuzz funcs with the testing signature count; all refs checked; repo-local path; read errors reported.
- L6: blank line before the field in the login-lockout doc.
- INFO: `TestFindingRegressionCheckCatchesPlantedErrors` drives the check over 6 good and 13 planted bad docs in a temp dir; each bad doc must be reported and named.

**Evidence at head**
- Default run: 46 docs, 0 required yet, 43 grandfathered, 3 named tests checked, 0 N/A; rollout found nothing. Both tests also pass with `KEYORIX_GUARD_ROLLOUT=enforce`.
- `go test ./internal/docsdrift/ ./internal/guardrules/ -count=1`: ok. `go test ./scripts/ci/guardinputs/ -count=1 -timeout 40m`: ok (TestGuardInputsMapIsLive, TestGuardInputsCoverSkippedPaths included).
- `scripts/guard-meets-open-prs.sh -p ./internal/docsdrift -r 'TestFindingRegressionTests_NamedTestsExist' 4780 4775 4767 4774 4773 4785` (enforce mode):

| target | result |
|---|---|
| HEAD + origin/main | PASS |
| + #4780 (only other open PR touching docs/findings; its docs are pre-cutoff triage docs) | PASS |
| + #4775 | PASS |
| + #4767 | PASS |
| + #4774 | PASS |
| + #4773 | PASS |
| + #4785 | PASS |

- go vet, golangci-lint, offline semgrep on the changed .go file: clean. Changelog fragment check: ok.

**Not verified:** that a named test actually exercises the bug or passes (the doc says so; CI covers passing). Tests declared by other idioms (methods, generated tables) are not recognised. The CLAUDE.md edit changes project instructions; please read that section.

Session: REVFIX-4784-1
