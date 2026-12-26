- **INV-CORE-anchor-read-never-reads-valid-below-anchor** With `audit.anchor_publication.dir`
  set, the server reads the directory at start (`SeedAuditWatermark`) and at every full
  verification (`VerifyAuditChain`) and raises the in-memory watermark to the newest anchor
  that authenticates under the current checkpoint key and seal list; it never lowers it
  (files removed while running do not count). A trail restored below that anchor's count
  therefore reads BROKEN in the incremental report, the full walk and the next checkpoint
  write, and the full walk also reads BROKEN when the head row of any authenticated anchor
  (not only the newest: a fork checkpointed again has a newer anchor of its own) exists with
  another hash or is gone without a signed retention purge past it. An empty directory behind the
  `system.audit_anchor_publication_enabled` marker reads BROKEN. A file under the current key
  version that authenticates under none of the seal lists the database holds (none, the first
  record, ..., all of them) reads BROKEN whatever else the directory holds (rolled back past an
  accepted loss, or altered; the rule accept-loss applies), and while it does every checkpoint
  write is refused (`auditAnchorCheckpointRefusal`); anchors from before a later seal neither
  raise the watermark nor have their head checked. Files of which none
  authenticates, or a directory that cannot be read, read `not_proven`, never valid. The
  watermark is bumped outside the publication mutex (lock order). Why: ADR-127 §5.3, §5.4
  (#5249: a whole-trail rollback made while no server runs). Guard: internal/auditverify
  `TestRollbackProof_WholeSnapshotRestored_DetectedWithAnchorDir`,
  `TestRollbackProof_WholeSnapshotRestoredThenReplayed_DetectedWithAnchorDir`,
  `TestRollbackProof_ReplayedThenCheckpointed_OlderAnchorStillChecked`,
  `TestAnchorRead_NoneAuthenticates_NotProven`, `TestAnchorRead_UnreadableAtRuntime_NotProven`,
  `TestRollbackProof_RestoredBeforeSeal_DetectedWithAnchorDir`,
  `TestAnchorRead_PreSealAndPostSealAnchors_NotBroken`,
  `TestAnchorRead_PreSealAnchorAboveSurvivingCount_NotBroken` (a pre-seal anchor above the
  surviving count: a restarted core still checkpoints; SQLite and PostgreSQL).
