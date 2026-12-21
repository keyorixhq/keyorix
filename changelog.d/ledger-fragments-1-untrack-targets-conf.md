### Changed

- `scripts/fuzzing/targets.conf` is no longer committed. `scripts/fuzzing/targets.d/*.conf` is the only fuzz target list; `scripts/fuzzing/gen-targets-conf.sh` builds the flat file on demand (gitignored, or `--stdout`), and `gen-targets-conf.sh --check` (CI `fuzz-targets` job, pre-push hook) now fails if `targets.conf` is tracked again. Adding a fuzz target no longer rewrites a shared generated file, which was the most frequent drift conflict in the merge queue.
