### Fixed
- **`keyorix-server admin restore --allow-rollback` no longer reuses audit event ids of the database it replaces (#5426).** The restored audit id now starts above the replaced database's own newest id, even when the host's witness file or an anchor reports a lower head. Before, new audit rows could take ids that the replaced database had already used, and that a SIEM may already hold. The `admin.restore_rollback_override` event now names that higher head.

### Testing
- New tests: `TestCheckRollbackProtection_FloorIncludesDestinationAboveWitness` and `TestRollbackRestore_DestinationAboveWitness_NoIDReused` (SQLite; the PostgreSQL twin runs under `KEYORIX_TEST_PG_DSN`).
