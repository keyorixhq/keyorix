### Added

- Cross-SDK differential test harness (`scripts/fuzzing/sdkdiff`, `docs/fuzzing/sdk-diff.md`): one OpenAPI-derived operation sequence is run through raw HTTP and the Go, Node, Python and Java SDKs, and the wire request, outcome, final state and audit entries are compared. Test-only; no runtime change.
