### Documentation
- **SQLite to PostgreSQL move: rotated-KEK and tampered-chain legs, rollback steps, downtime and what is not migrated.** `docs/operator/drill-sqlite-to-postgres.md` now records the verified behaviour of a source whose KEK was rotated, the refusal of the pre-rotation passphrase, which audit events the move writes, and that a tampered source row is reported as BROKEN by `verify-audit` and by `admin restore` (exit 1), not hidden.

### Testing
- **`scripts/migrate/sqlite-to-pg-kek-tamper-check.sh`** drives those two legs with the real binaries against PostgreSQL (`KEYORIX_TEST_PG_DSN`-style DSN files, no container).
