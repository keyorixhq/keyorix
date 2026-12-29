### Fixed
- **The audit page labels a project created without all its environments.** The `project.environment_seed_failed` event now reads "Project created, environments could not be created" instead of the humanized event name. The event name is unchanged. Guarded by the web test `eventLabelsParity` and `TestProjectEnvironmentSeedFailed_HasCuratedWebLabel`.
