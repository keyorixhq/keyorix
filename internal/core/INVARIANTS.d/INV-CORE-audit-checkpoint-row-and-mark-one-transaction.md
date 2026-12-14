- **INV-CORE-audit-checkpoint-row-and-mark-one-transaction** A checkpoint row and the
  high-water mark it raises commit in one transaction (`commitAuditCheckpoint`, used by the
  full and the incremental checkpoint writer): the row is written through the transaction, the
  mark's compare-and-set (`casAuditHighWaterOn`) runs through the same transaction, and any
  failure of either (a lost acknowledgement of the row write, a failed or twice-lost mark
  write, a mark that cannot be signed) rolls both back and refuses the checkpoint. So the
  stored mark always certifies the newest checkpoint; no signed checkpoint sits above the
  anti-rollback mark. The in-memory watermark, the witness file, the RFC 3161 anchor and the
  anchor publication follow only after the commit, inside `WithAuditCheckpointLock`. Why:
  GUARD-ENFORCE-TAILS-2 pinned the lost-acknowledgement gap
  (`TestPartialCommit_AuditCheckpointLostAckLeavesHighWaterBehind`); AUDIT-LOCK-TAILS-1.
  Guard: `TestAuditCheckpoint_RowAndHighWaterCommitTogether` (`internal/core`, full and
  incremental writer, SQLite and PostgreSQL; red before the fix). Not covered: `admin audit
  accept-loss` (`audit_seal_accept.go`) writes its checkpoint and its mark in separate
  statements under the exclusive database lock with the server stopped.
