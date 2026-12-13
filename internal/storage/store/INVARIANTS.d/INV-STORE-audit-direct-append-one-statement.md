- **INV-STORE-audit-direct-append-one-statement** On Postgres the direct append
  (`logAuditEventDirectPostgres`, the path of every audit row written inside a business
  transaction, a secret mutation's row among them) runs exactly ONE statement between
  `pg_advisory_xact_lock(KEYAUDIT)` and the caller's COMMIT: the events INSERT, which reads the
  id-DESC head in a CTE (genesis when there is none or it is an unchained legacy row) and
  computes `prev_hash` and `entry_hash` in SQL. Its snapshot is taken after the lock statement
  returned, so the head is the committed head and the chain order is the commit order, as with
  the separate head SELECT it replaces. The access-log row (not chained) is inserted before the
  lock. Go encodes every hashed field except the prev hash (`auditEntryHashTail`, the same bytes
  `computeAuditEntryHash` writes), and Go recomputes the hash over the returned `prev_hash`:
  unless it equals the stored `entry_hash` the append fails and the caller's transaction rolls
  back, so the SQL encoding cannot drift from the verifier's without failing closed. The chain
  bytes and the verifier are unchanged. The path still invalidates the flusher's head cache
  (`INV-STORE-audit-one-flight-commit` rule 3). SQLite keeps the Go path. Why: PERF-AUDIT-LOCK-1
  (F1) — KEYAUDIT is held to COMMIT, so audited writes are capped at 1 / hold; the hold carried
  three statements (head SELECT, events INSERT, access-log INSERT).
  Guard: `internal/storage/store` `TestDirectAppend_PostgresOneStatementUnderLock` (statements
  after the lock, counted by a pgx tracer: red at 4 before the change),
  `TestDirectAppend_PostgresReplicasStayChainedInCommitOrder` (five replicas, commits with and without an access-log row, rollbacks
  after the append and flusher appends: chain verifies, no fork,
  exactly the committed rows), `TestDirectAppend_PostgresLinkMatchesTheGoEncoding` (every hashed
  field, multibyte, genesis and legacy head, two appends in one transaction), `TestDirectAppend_PostgresStoredHashMismatchFailsClosed`,
  `TestAcceptAuditLinkedRow` (all pg-gated except the last), and `TestAuditChain_GoldenBytes_Postgres`.
