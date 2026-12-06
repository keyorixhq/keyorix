Ports the DEPMATRIX1 session branch (2026-11-19) and redesigns its guard so it cannot fail unrelated pull requests.

**What it adds.** `scripts/fuzzing/depmatrix`: a generator that classifies every direct dependency by reach (is it fed untrusted input?) and fuzz coverage. `go run ./scripts/fuzzing/depmatrix` writes the matrix to `.scratch/depmatrix/` (git-ignored). The matrix is derived data (versions, import counts, reach, fuzz), so it is **not committed**.

**Why the original test was dropped.** `TestDepFuzzMatrixNotStale` byte-compared a committed `dep-fuzz-matrix.json` with a regeneration. Versions and import counts are in that file, so every dependency bump and every new import of a third-party module would have failed it, and a 1200-line file edited by many PRs is the shared-file pattern the changelog, config docs and ledgers were already moved off.

**What is checked instead** (`gaps.go`, `depmatrix_test.go`). The only human decision is why an untrusted-reachable dependency has no fuzz target yet. That is one fragment per module in `docs/fuzz/dep-fuzz.d/` (module, expiry, reason). The guard fails when an untrusted+unfuzzed dependency has no fragment, when a fragment names a dependency that is no longer a gap, when two fragments name one module, or (nightly only, via `guardrules.CheckExpiry`) when an expiry has passed. It reads only module, reach and fuzz, never version or import count. Both live guards report through `guardrules.Rollout` (rows in `docs/guard-rollout.d/`, introduced_by this PR). Only direct requires are tracked, so a transitive bump adds no rows.

**Seeded fragments:** `aws-sdk-go-v2/service/iam` (2027-02-28) and `golang.org/x/sync` (2027-05-31), with the reasons from the 2026-11-19 gap analysis. A third gap, `oapi-codegen/runtime`, is closed by #4775 (a fuzz harness for it).

**Merge order: #4775 first.** Until it lands, `oapi-codegen/runtime` is an open gap with no fragment and the guard reports it (report-only on PR and merge-queue runs; blocking on main pushes and nightly).

**Evidence at head**
- Synthetic calibration (`TestCheckGaps_Calibration`): one known-good case and four planted violations (unexempted gap, exemption left after the module got a fuzz target, exemption for a removed module, duplicate fragment) each produce exactly the expected finding; `TestCheckGaps_IgnoresVersionAndImportCount` pins the property that made the old test noisy; `TestParseGapExemption` covers good and malformed fragments.
- Live proofs on the working tree (temporary edits, reverted): green with an `oapi-codegen/runtime` fragment; deleting the `iam` fragment turns `EveryOpenGapIsExempt` red naming the module and the file to add; a fragment for a fuzzed module (`cloud.google.com/go/kms`) turns `NoStaleOrDuplicateExemption` red; changing `golang.org/x/sync` to v0.0.1 in `go.mod` leaves the guards green.
- statemap (`stores.tsv` regenerated with `statemapgen` for the generator's file writes), `internal/guardrules` tests (rollout rows) and the changelog check pass.

**scripts/guard-meets-open-prs.sh** (KEYORIX_GUARD_ROLLOUT=enforce; main plus the 5 most recently updated open PRs' merge results, run at head 9f5255e18-era tree):

| target | result |
|---|---|
| HEAD + origin/main | FAIL: `oapi-codegen/runtime` has no fuzz target and no fragment |
| + #4778 | FAIL: same single finding |
| + #4773 | FAIL: same single finding |
| + #4774 | FAIL: same single finding |
| + #4775 | PASS |
| + #4776 | FAIL: same single finding |

Every failure is the one known gap, not something introduced by those PRs; with #4775 merged the guard passes. After #4775 lands this table should read PASS throughout.

**Not verified:** that an exemption's reason is true; fuzz target quality; indirect dependencies.
