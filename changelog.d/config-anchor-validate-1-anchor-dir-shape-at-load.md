### Fixed

- `audit.anchor_publication.dir` is now checked at config load: a relative path, or one that is not clean (`..`, `.`, repeated or trailing separators), is refused with an error naming the setting. The check existed but was never called, so such a value was accepted by the config. An empty value (publication off) is still valid. The start-up directory check is unchanged.

### Changed

- A new test in `internal/config` fails when a `validate*(c *Config)` function is never referenced from non-test code (report-only on pull requests until its rollout row is deleted). Two unexported helpers in `server/` that only tests called were removed from non-test code (`createTLSConfig` moved to a test file, `adr112UpgradeGraceEligible` deleted); no runtime change.
