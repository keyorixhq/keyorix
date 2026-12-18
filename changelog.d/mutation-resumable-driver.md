### Added
- **A resumable driver for mutation runs (`scripts/mutation-testing/mutation-resumable.sh`).** It runs gremlins once per file and keeps each finished result in a ledger, so a stopped run continues instead of starting over. Tooling only; the weekly timer is unchanged. See `docs/fuzzing/mutation-resumable.md`.
