### Testing

- 31 repo-wide guards that were report-only on pull_request and merge_group runs (rows in `docs/guard-rollout.d`) now block there as well as on main and the nightly run. Each passed in enforce mode at main before its row was deleted; four rows stay (two need a `scripts/ci/guard-inputs.d` edit, two are deleted by #5360). No runtime change.
