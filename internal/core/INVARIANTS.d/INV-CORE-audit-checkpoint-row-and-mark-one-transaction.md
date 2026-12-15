- **INV-CORE-audit-checkpoint-row-and-mark-one-transaction** A checkpoint row and the
  high-water mark written with it commit in one transaction (`writeAuditCheckpointWithMark`,
  used by `commitAuditCheckpoint` for the full and the incremental checkpoint writer, and by
  `resealAuditCheckpoint` for the re-seal of `admin audit accept-loss` and of the audit
  repairs): the row is written through the transaction, the mark write runs through the same
  transaction (the writers' compare-and-set `casAuditHighWaterOn`; the re-seal's overwrite,
  which lowers the mark to what survives), and any failure of either (a lost acknowledgement
  of the row write, a failed or twice-lost mark write, a mark that cannot be signed, a crash
  between the two) rolls both back and refuses the write. So the stored mark always names
  the newest checkpoint; no signed checkpoint sits above the anti-rollback mark. The
  in-memory watermark, the witness file, the RFC 3161 anchor and the anchor publication
  follow only after the commit, inside `WithAuditCheckpointLock`. Why: GUARD-ENFORCE-TAILS-2
  pinned the lost-acknowledgement gap
  (`TestPartialCommit_AuditCheckpointLostAckLeavesHighWaterBehind`); AUDIT-LOCK-TAILS-1;
  AUDIT-ACCEPT-ATOMIC-1 (the re-seal). Guard: `TestAuditCheckpoint_RowAndHighWaterCommitTogether`
  (full and incremental writer) and `TestAcceptLoss_ResealRowAndHighWaterCommitTogether`
  (accept-loss re-seal), both `internal/core`, SQLite and PostgreSQL, red before their fix. A
  re-seal row above a stale mark left by an older binary reads not sealed and the re-run
  completes it: `TestAcceptLoss_LegacyResealRowWithoutMarkResumes` (KEY-RESTORE-TAILS-3).
  Not covered: the witness file and the RFC 3161 receipt live outside the database and are
  written after the commit (best-effort); the key transition
  re-signs the mark alone (`resignCarriedHighWater`, one compare-and-set, no checkpoint row)
  and `UpdateAuditCheckpointAnchor` updates an existing row's receipt alone, so neither is a
  row-and-mark pair.
