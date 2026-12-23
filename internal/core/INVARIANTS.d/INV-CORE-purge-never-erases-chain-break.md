- **INV-CORE-purge-never-erases-chain-break** A retention purge (`PurgeAuditLogs`) never
  brings a broken audit chain back to valid. Inside its transaction, before the delete, it
  walks from the previous authenticated retention anchor through the first row it keeps
  (`walkPurgedPrefix`). A break in the removed rows, or at the kept row's link, is signed
  into the new anchor as a v4 `purged_break` (`nextPurgedBreak`,
  `auditRetentionAnchorCanonicalV4`). Backdated `event_time` is covered because it is hashed.
  Later purges carry the break forward, and a key change re-signs it
  (`resignCarriedRetentionAnchor`). While an authenticated anchor carries it,
  `VerifyAuditChain`, the chain-start walks and the incremental tail check
  (`applyPurgedBreak`) read broken at the first broken id. A healthy purge still writes
  v2/v3. **Not covered:** a pre-v4 binary that finds every row purged and no checkpoint
  ever written reads valid online, as it did before #5926. The seal list the purge walk
  steps over is read before the transaction (`purgeWalkGaps`); this fails closed. Why:
  #5926. Guard: `TestPurgeAfterBreak_*` (`internal/auditverify`, SQLite and Postgres),
  `TestPurgedBreak_*`, `TestNextPurgedBreak`, `TestAuditRetentionAnchorV4_*`,
  `TestAuditRetentionAnchorCanonicalV4_ExactByteFormat`.
