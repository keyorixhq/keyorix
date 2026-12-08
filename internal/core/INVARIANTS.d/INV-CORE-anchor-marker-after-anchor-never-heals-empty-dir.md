- **INV-CORE-anchor-marker-after-anchor-never-heals-empty-dir** `StartAuditAnchorPublication`
  publishes the newest checkpoint's anchor when the directory lacks it (catch-up) and writes
  `system.audit_anchor_publication_enabled` only once the directory holds an anchor this trail
  authenticates (or after the first successful publication), and only when the trail holds no
  marker yet: a second start writes neither again, and a trail with no checkpoint gets its
  marker with the first published anchor (after `WriteAuditCheckpoint` and after the
  scheduler's `WriteAuditCheckpointIncremental`), never in front of an empty directory. While the read
  reports the marker with an empty directory (BROKEN), nothing is published into it, by the
  catch-up or by a checkpoint, so the evidence survives the next start. A marker search or
  write failure at start refuses the start; after a checkpoint it is logged and retried.
  Why: ADR-127 A1.4, §5.4 (#5249). Guard: internal/auditverify
  `TestAnchorEnable_PreExistingTrail_CatchUpAndMarkerOnce`,
  `TestAnchorEnable_NoCheckpointYet_MarkerWaitsForFirstAnchor`,
  `TestAnchorRead_MarkerWithoutAnchors_Broken` (SQLite and PostgreSQL).
