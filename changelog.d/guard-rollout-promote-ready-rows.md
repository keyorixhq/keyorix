### Testing

- 33 repo-wide guards that were report-only on pull_request and merge_group runs (rows in `docs/guard-rollout.d`) now block there as well as on main and the nightly run. Each passed in enforce mode at main before its row was deleted; two rows stay because deleting them needs a `scripts/ci/guard-inputs.d` edit. No runtime change.
