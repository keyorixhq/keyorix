- **INV-CORE-restart-resume-never-hides-state-discontinuity** A segment restart reads
  unfinished (`auditRestartStepsMissing`) only while the verification state row decodes,
  authenticates, carries no discontinuity other than this restart's own, and lacks the
  restart's accepted entry; or when there is no row and nothing shows one ever existed (no
  state marker or discontinuity event, no generation seen by this server). A row that is
  missing although one existed, is garbled or unauthenticated, or carries another
  discontinuity is the loader's sticky verification-state discontinuity, never an unfinished
  restart. `ResumeAuditSegmentRestart` refuses over it (the remedy is a new restart record
  naming the discontinuity and its reason, ADR-134 D2), and refuses when any signed checkpoint
  row (every row, not only the newest) or the high-water mark that verifies under the current
  seal list counts more events or a later head than the chain now holds
  (`auditRestartResumeLowerProblem`), so a resume never certifies a truncated tail. The offline
  twin (`internal/auditverify` `checkRestartUnfinished`) applies the same state rule except for
  the no-row-ever case (ADR-134 §4.4 known limit). Why: #6098. Guard:
  `TestRestartResume_StateDiscontinuity_NotUnfinished`, `TestRestartResume_TruncatedTail_Refused`,
  `TestRestartResume_TruncatedTail_OlderCheckpointStillCounts`,
  `TestRestartUnfinished_OfflineNamesResumeSeal` (`internal/core`, SQLite and PostgreSQL).
