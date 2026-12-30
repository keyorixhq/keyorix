### Testing

- **Several storage tests no longer assert wall-clock bounds.** The cascade-sweep DROP helper decides by state (transaction owns the connection) instead of a 100 ms deadline; the deferred-upgrade busy test bounds against its own `busy_timeout`; the two Postgres advisory-lock liveness tests assert `ErrAdvisoryLockLost` instead of a 3 s elapsed bound; the in-memory pool and named-lock queue tests wait on a pool/queue signal instead of a 100-200 ms sleep. These bounds had already failed merge-queue runs on loaded hosts (#6291).
