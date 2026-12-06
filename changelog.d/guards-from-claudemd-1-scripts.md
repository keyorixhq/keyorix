### Changed

- CI scripts: new report-only checks for edits to the flat docs (`check-flat-docs-edits.sh`) and for guard PRs that omit `guard-meets-open-prs` output (`check-guard-rollout-body.sh`); the Bug origin check accepts bullet and bold field lines and gains a `BUG_ORIGIN_ENFORCE=1` switch. New `docs/claude-md-enforcement-matrix.md`. No runtime change.
