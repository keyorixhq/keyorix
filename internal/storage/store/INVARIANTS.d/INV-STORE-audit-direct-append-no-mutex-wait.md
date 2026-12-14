- **INV-STORE-audit-direct-append-no-mutex-wait** On Postgres the direct append
  (`logAuditEventDirect` → `logAuditEventDirectPostgres`) never holds `auditChainMu` while it
  waits for `pg_advisory_xact_lock(KEYAUDIT)`; it does not take the mutex at all. KEYAUDIT is held
  to the caller's COMMIT, the mutex only until the append returns, so a transaction appending
  twice (A: KEYAUDIT from its first append, waiting for the mutex for its second) and another
  in-transaction append in the same process (B: the mutex, waiting for KEYAUDIT) waited on each
  other until B's `auditWriteTimeout` (10 s) failed B's append and, with a fail-closed sink, rolled
  B's mutation back. KEYAUDIT alone serializes the append: the linked INSERT reads the head after
  the lock (`INV-STORE-audit-direct-append-one-statement`). SQLite keeps the mutex: the root store
  always appends through the flusher, which never takes it, and `_txlock=immediate` stops two
  transaction-scoped stores from being open writers at once, so no transaction holds the writer
  lock while another waits on the mutex. Why: PERF-AUDIT-LOCK-1 found the order; it is reachable
  wherever one transaction makes two in-transaction appends (`withAuditedMutation` closures that
  write one row per item, e.g. a role-set replace adding two roles, `applyRoleSetOn`).
  Guard: `internal/storage/store` `TestDirectAppend_PostgresTwoAppendsPerTxDoNotDeadlock`
  (pg-gated; B's KEYAUDIT wait observed in `pg_locks`, then A's second append; red at base: B's
  append fails with `context deadline exceeded` after 10 s).
  SQLite guards (AUDIT-LOCK-TAILS-1): `internal/storage/store`
  `TestSQLiteRootAppend_NeverTakesAuditChainMu` (a root append completes with the mutex held;
  a transaction-scoped store, the only direct appender, shares the mutex) and `internal/storage`
  `TestSQLiteDirectAppend_SecondAppenderCannotInterleave` (on the store `createLocalStorage`
  opens, a transaction holds the writer lock from BEGIN, before its first append, and a second
  transaction-scoped appender cannot enter its transaction between the first one's two appends;
  a deferred-transaction control shows the writer-lock probe can fail). **Not covered**: a
  second process on the same file (the CLI) is held off by `_txlock=immediate` and the busy
  timeout, not by the in-process write gate the second test also exercises.
