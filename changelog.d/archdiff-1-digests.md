### Added

- Fuzzing: a cross-architecture differential. `scripts/fuzz/oracle-retrofit.sh --digest <dir>` replays the committed seeds through 43 stateless probes and writes one `<target>/<seed-sha256>.digest` line per input (no seed or result bytes); `scripts/fuzzing/archdiff-compare.sh` compares two such directories per target, and `scripts/fuzzing/archdiff-amd64.sh` runs the amd64 side on a Linux host. See `docs/fuzzing/arch-diff.md`.
