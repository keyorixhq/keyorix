### Changed
- **The repo-wide guard job now runs as three parallel legs and proves every guard still ran exactly once.** One `repo-guards` job took 1137–1206 s of `go test` against its 1200 s timeout. `scripts/ci/run-guards.sh --shard I/N` now runs only its share of the guard packages, balanced by measured times in `scripts/ci/guard-weights.tsv`. The `repo-guards` job keeps its name and fails unless every leg passed and `scripts/ci/guard-shards.py check` finds each guard package run exactly once. `run-guards.sh` without arguments still runs everything.

### Fixed
- **`TestAdminGuard_RefusesWhileServerRunning_ThenForceOverrides` no longer fails when another process takes its HTTP port first.** The test re-pins the port and boots again (at most three times) when the server logs "failed to bind HTTP listener", and it waits for the server to confirm the bind. Before, a server that held the presence lock but never bound could make the test fail.
