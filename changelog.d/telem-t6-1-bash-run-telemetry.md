### Internal
- **Bash writer for run telemetry (schema 1).** `scripts/fuzzing/lib/telemetry.sh` writes the same files as the Go engine, opt-in through `RUN_TELEMETRY_DIR`; `oracle-health.sh` uses it. Unset, nothing changes. Guarded by a byte-for-byte golden test; see `docs/fuzzing/run-telemetry-bash.md`.
