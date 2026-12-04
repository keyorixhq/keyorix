### Fixed

- test(fuzz): the healthscan hostile-vault fuzzer's O4 allocation allowance now covers the in-process hostile server's own gzip-bomb allocations (6x the per-response cap instead of 3x), so a scan that stays within its own share no longer fails the oracle (KFZ-2026-205). Harness calibration only; no product code changed.
