### Changed

- Test registry tables (server/faultops, internal/core, internal/core/guards): a new guard fails when a table's declared literal gains a row instead of a new `register…` entry file. Report-only on pull requests until its rollout row is deleted; no runtime change.
