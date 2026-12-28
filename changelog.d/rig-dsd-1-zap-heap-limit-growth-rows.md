### Internal
- **`make check-growth` is green again.** Two rows of `scripts/ci/growth-ceilings.tsv` were raised to their measured values, each with the PRs that caused the growth in its reason: `internal/storage/store` 115 to 116 files (#6198, environment purge cascade) and `server/admin` 86 to 89 files (#6203 admin restore, #6200 post-quantum posture). No other row, guard or ledger changed.
