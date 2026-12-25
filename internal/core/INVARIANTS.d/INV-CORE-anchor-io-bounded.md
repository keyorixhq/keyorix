- **INV-CORE-anchor-io-bounded** Every operation on `audit.anchor_publication.dir` (a
  publication, the catch-up's look-up, an online read) goes through the publisher wired by
  `SetAuditAnchorPublisher`, which stops waiting even when the call below ignores ctx (a
  hung NFS mount blocks in the kernel): a publication or look-up after `AuditAnchorIOTimeout`
  (10s), a read after 10s without progress (`ports.ReportAuditAnchorReadProgress`, after the
  listing and after each file) or after `AuditAnchorReadCeiling` (5 minutes) in total. So the
  checkpoint lock is held at most 10s past a stuck call, and a large directory that keeps
  answering is not mistaken for a hung one. Past the bound the operation fails as any other: a
  publication is counted and reported `not_proven`, a read reports `not_proven`, never valid
  and never an empty directory. While an earlier call cut off by its bound is still blocked
  every new call fails at once ("was not attempted"), so a hung mount costs one blocked
  goroutine, not one per checkpoint; a call its caller cancelled is not counted. The start-up
  check (`auditanchor.CheckAtStart`) refuses the start on the same two bounds. Why: ADR-127
  A1.2 (fail closed on reading; a write failure never becomes an outage, a hang included).
  Guard: internal/auditverify `TestAnchorPublish_HungDirectory_CheckpointLockReleasedWithinBound`,
  `TestAnchorRead_HungDirectory_FullVerificationNotProven`,
  `TestAnchorRead_LargeDirectoryPastBound_FullVerificationReadsIt`,
  `TestAnchorRead_StallsMidRead_FullVerificationNotProven`,
  `TestAnchorRead_StallsBeforeFirstProgress_FullVerificationNotProven`,
  `TestAnchorRead_PastCeiling_FullVerificationNotProven` (SQLite and PostgreSQL);
  internal/auditanchor `TestAnchorDirReads_EndedContext_ErrorNotEmptyList`,
  `TestCheckAtStart_*`; internal/core `TestBoundedAnchorCall_CallerCancelNotCountedAsBlocked`.
