### Changed

- `scripts/guard-meets-open-prs.sh` can run a guard that lives under `./cli/` (it tests that package from the `cli` module), and its result table is still printed when a target fails without a test-failure line, such as a build error.
