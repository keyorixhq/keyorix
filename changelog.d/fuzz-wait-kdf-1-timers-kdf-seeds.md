### Testing

- `FuzzCanaryLeakUnderFault` is seeded with one input per operation and fault kind (132 seeds instead of 3,168, 1,700 of which only skipped), so a short run reaches mutation. The full operation x call x kind sweep runs as the plain test `TestCanaryLeakEveryCallEveryKind`.

### Internal

- **`make check-growth` is green on main again.** Two rows of `scripts/ci/growth-ceilings.tsv` were raised to their measured values: `internal/storage/store` 115 to 116 files (environment purge reference removal) and `server/admin` 86 to 89 files (restore credential and verify-before-install steps, post-quantum KEK posture check). No other row changed.
