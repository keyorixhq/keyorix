### Changed

- CI: the coverage-floor and exclusion freshness checks in `scripts/ci-test-legs.sh` now compute dates on both GNU and BSD `date`, so they run on macOS without `date: illegal option`; an unparseable `added` date now reports and fails the check instead of being read as a missing value.
- CI: `TestNoTestFileIsBuildIgnored` reports through `guardrules.Rollout` (row in `docs/guard-rollout.d/`), so it is report-only on pull requests until promoted.
