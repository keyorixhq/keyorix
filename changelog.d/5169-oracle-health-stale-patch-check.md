### Internal

- Oracle health: new `scripts/fuzzing/oracle-health/check-patches.sh` runs `git apply --check` for every planted-defect patch in `entries.d`, using the runner's own `oh_parse_conf`. A stale or missing patch, a conf the runner would refuse (`CONF-ERROR`) and an empty registry all fail the check instead of being skipped. Covered by `tests/check_patches.bats`. Test tooling only; no product change.
