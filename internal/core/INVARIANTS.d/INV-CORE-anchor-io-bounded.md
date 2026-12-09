- **INV-CORE-anchor-io-bounded** Every operation on `audit.anchor_publication.dir` (a
  publication, the catch-up's look-up, an online read) goes through the publisher wired by
  `SetAuditAnchorPublisher`, which stops waiting after `AuditAnchorIOTimeout` (10s) even
  when the call below ignores ctx (a hung NFS mount blocks in the kernel), so the checkpoint
  lock is held at most that long. Past the bound the operation fails as any other: a
  publication is counted and reported `not_proven`, a read reports `not_proven`, never valid
  and never an empty directory. While an earlier call is still blocked every new call fails
  at once ("was not attempted"), so a hung mount costs one blocked goroutine, not one per
  checkpoint. The start-up check (`auditanchor.CheckAtStart`) refuses the start when it
  does not finish within the bound. Why: ADR-127 A1.2 (fail closed on reading; a write
  failure never becomes an outage, a hang included). Guard: internal/auditverify
  `TestAnchorPublish_HungDirectory_CheckpointLockReleasedWithinBound`,
  `TestAnchorRead_HungDirectory_FullVerificationNotProven` (SQLite and PostgreSQL);
  internal/auditanchor `TestAnchorDirReads_EndedContext_ErrorNotEmptyList`.
