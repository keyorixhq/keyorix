### Added
- Test tooling: a SQL-layer tenant oracle (`internal/fuzzutil/sqltenant`) that wraps the `database/sql` driver in tests and reports tenant-table statements without a tenant predicate, INSERTs for another tenant, and returned rows from another tenant. Off unless `KEYORIX_SQLTENANT_ORACLE` is set; no production code changes. See `docs/fuzzing/sql-tenant-oracle.md`.
