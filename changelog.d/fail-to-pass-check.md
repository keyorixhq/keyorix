### Added

- `scripts/ci/check-fail-to-pass.py`: a report-only CI helper that runs the tests a security-fix PR adds against the base tree with the fix reverted, and lists any new test that still passes there.
