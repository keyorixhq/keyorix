- **INV-CORE-anchor-publication-never-fails-writes** With `audit.anchor_publication.dir` set,
  a checkpoint is published only after its row is committed and after `advanceAuditHighWater`'s
  compare-and-set, inside `WithAuditCheckpointLock`, never in the transaction (a checkpoint
  that does not commit leaves no anchor). A publication that fails never fails the checkpoint
  and never refuses an audit write: it is logged, counted
  (`keyorix_audit_anchor_publication_failures_total`) and lowers a report that would read
  valid, sealed or repaired to `not_proven` ("the newest checkpoint was not published since
  <time>") until a publication succeeds. The start-up catch-up publishes only a checkpoint
  that authenticates under the current key and seal list, and is idempotent. Why: ADR-127
  §5.1 and A1.2 (fail closed applies to reading, not to writing). Guard: internal/auditverify
  `TestAnchorPublish_AfterCommitOnly`, `TestAnchorPublish_FailureNeverFailsCheckpoint`,
  `TestAnchorPublish_TwoCoresOnePGDatabase_DistinctFiles`,
  `TestAnchorPublish_StartCatchUp_Idempotent` (SQLite and PostgreSQL).
