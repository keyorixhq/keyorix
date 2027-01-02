### Internal

- `scripts/check-closures.sh` now judges a proving test by its leaf subtests too: a parent that prints `--- PASS` while every subtest skipped counts as a skip (a failure for a `default-ci` row, a gate-skip for a `pg-gated` row without a DSN); a mix of passing and skipping subtests is still ok.
