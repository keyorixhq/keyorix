### Changed
- Test harness only: the mixed-version rolling-upgrade test (`scripts/e2e/mixed_version_test.go`) keeps v0.96.3 as its default N-1 binary, and its comment now says why: it is the newest release below HEAD's schema-epoch floor, which the test asserts, so v0.97.x cannot be N-1 until the floor is raised again (#4700).
