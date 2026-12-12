### Documentation
- **Read-path cache spec matches the shipped generation.** `docs/specs/read-path-cache-ordering.md` now describes the latest-version cache generation as the newest row's `(id, version_number, read_count, cache_epoch)` (PERF-READPATH-VERSIONS-1), not the old `(count, max, sum, sum)` aggregate.
- **PostgreSQL in a container: size `/dev/shm`.** `docs/operations/postgres-single-binary.md` explains that Docker's default 64 MB `/dev/shm` makes a parallel `VACUUM` of a large table fail, and gives the two fixes (`--shm-size`, or `max_parallel_maintenance_workers = 0`).
