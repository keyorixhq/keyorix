### Fixed
- **The nightly report-only guard run no longer goes red on a guard that needs PostgreSQL.** `scripts/guard-rollout-status.sh` reports a guard that skipped only because `KEYORIX_TEST_PG_DSN` is unset as `skip-needs-pg` (not evaluated, row kept, job green) instead of "did not run"; every other skip and every failure still fails the run.
