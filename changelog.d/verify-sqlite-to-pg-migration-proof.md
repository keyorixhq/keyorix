### Documentation
- **SQLite to PostgreSQL migration proof.** `docs/operations/sqlite-to-postgres-proof.md` records a run of the documented path (`admin backup` + `admin restore`) with data, logins incl. MFA and a recovery code, a PAT, KEK and DEK rotation, backup/restore on PostgreSQL and rollback, and what was not proven (TLS `verify-full`, PostgreSQL 17, containers). Defects found: #4922, #4923.

### Testing
- **`scripts/pg-migration-proof/proof.sh`** drives that proof against two empty PostgreSQL databases.
