# MUTD-1 report: resumable gremlins driver

Reading taken (nobody to ask): "package test-tree sha" = all `*_test.go` plus `testdata/**` under the package dir; the driver runs on one package at a time from `KEYORIX_REPO`/cwd. No PR opened (never push, no gh), so the closing line has no PR number.

## Where the old timer is
- `scripts/mutation-testing/run-mutation.sh` (PACKAGES list; one `gremlins unleash` per package, `--workers $MUTATION_WORKERS`)
- `scripts/mutation-testing/systemd/keyorix-mutation.{service,timer}` (`OnCalendar=Tue *-*-* 05:00:00`), plus the cache-trim service/timer. Not changed.

## Committed
- `scripts/mutation-testing/mutation-resumable.sh` (driver; flags --package --files-from --ledger --max-files --dry-run --report, plus --strict and `-- <gremlins flags>`)
- `scripts/mutation-testing/mutation-resumable_test.sh` (fake gremlins)
- `docs/fuzzing/mutation-resumable.md`, `changelog.d/mutation-resumable-driver.md`

## Ledger key
sha256 of: file path, file sha256, package test-tree sha256, first line of `gremlins version`, extra flags, strict flag (+ all non-test sources sha when `--strict`). Entry = `<slug>--<key>.json` (metadata + gremlins JSON verbatim + date + duration_s), written to `.tmp-*` then renamed.

## Tests (22 checks, all pass; shellcheck clean apart from SC2016 info in the test's quoted eval strings)
Resume after SIGKILL (verdicts identical to uninterrupted run), SIGTERM exit 130, one gremlins call per file with only that file un-excluded, skip of finished files, key change on file / test file / testdata / gremlins version / flags / --strict, default vs strict sibling change, --max-files, --dry-run, --files-from, report TOTAL equals ledger, stale marking, unusable gremlins result not recorded + non-zero exit.
Red proofs (subject broken, test went red): file sha removed from key -> 3 checks fail; test-tree sha removed -> 2 fail.
NOT red-proven: the temp-then-rename write. With the instant fake, writing straight to the final name is not caught (tested: 0 failures), so that test only checks the observable property (no unparsable entry after a kill), not the mechanism.

## NOT verified
- No real gremlins run: real `-E` matching (fake uses bash ERE; driver passes `(^|/)escaped/path$`), real flag syntax, exit-code behaviour, real `gremlins version` output format.
- Per-file overhead of the repeated coverage pass is unmeasured (duration_s is recorded for it). No performance numbers claimed beyond the task facts.
- Default key ignores sibling source changes (documented; --strict covers it).
- SIGKILLed driver leaves its gremlins child running (writes only to temp dir).
- Not wired into the timer or run-mutation.sh (out of scope).

## LEFTOVERS
- TODO-ISSUE: wire driver into the timer service after a real 3-file acceptance run (kill/resume vs uninterrupted) on pve01 CT 100.
- TODO-ISSUE: measure per-file coverage-pass overhead.

MUTD-1 DONE (no PR: not pushed)
