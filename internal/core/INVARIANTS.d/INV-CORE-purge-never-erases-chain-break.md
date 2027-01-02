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
  v2/v3. On PostgreSQL the anchor trigger (`store.EnsureAuditRetentionAnchorTrigger`)
  accepts v2 to v3/v4 and refuses to replace a v4 anchor with an older layout, so a pre-v4
  replica's purge rolls back whole. **Not covered:** a pre-v4 binary that finds every row
  purged and no checkpoint ever written reads valid online, as it did before #5926; a
  pre-v4 binary's purge on SQLite, or after a rollback, or while a restarted pre-v4 replica
  has put back the older trigger body, erases the break (only the schema-epoch floor stops
  that binary from starting). The seal list the purge walk
  steps over is authenticated before the transaction (`purgeWalkGaps`) and its stored row is
  re-read inside it, under the legal-hold lock (`purgeWalkSealsMoved`): a seal or restart
  accepted in between rolls the attempt back and the purge starts over with the new list, and
  after `purgeWalkSealAttempts` tries it gives up without deleting anything; a restart that
  wrote its record but did not complete stops the retry at the unfinished-restart refusal,
  with nothing deleted. On a
  restarted chain (ADR-134 §10.1 rules 1, 2, 7; #6099; `planAuditPurge`) the purge removes a
  closed segment whole or not at all (a cutoff inside one is lowered to its first row, and a
  first survivor inside one rolls the purge back), removes nothing while a closed segment or
  genesis row does not verify, and walks only the current segment for the purged break. Both
  verifiers apply one rule to an anchor's purged break (`purgedBreakInForce`, mirrored in
  `internal/auditverify`): in force unless its first broken id is at or before the tail the
  newest authenticated restart record closed. Why: #5926, #6099. Guard: `TestPurgeRestarted_*`
  (`internal/core`, SQLite and PostgreSQL; `TestPurgeRestarted_TamperedClosedSegment_PurgeRemovesNothing`
  for the closed segment that does not verify), `TestPurgeAfterBreak_*` (`internal/auditverify`, SQLite and Postgres),
  `TestPurgedBreak_*` (PostgreSQL with the production trigger),
  `TestAuditRetentionAnchor_PreV4PurgeCannotDropThePurgedBreak_Postgres`,
  `TestAuditRetentionAnchor_OlderLayoutCannotReplaceV2_Postgres`, `TestNextPurgedBreak`, `TestAuditRetentionAnchorV4_*`,
  `TestAuditRetentionAnchorCanonicalV4_ExactByteFormat`,
  `TestPurgeAuditLogs_SealAcceptedBeforeTransaction_NoPurgedBreak`,
  `TestPurgeAuditLogs_SealListKeepsMoving_DeletesNothing`,
  `TestPurgeAuditLogs_RestartAcceptedBeforeTransaction_StaysRestarted`,
  `TestPurgeAuditLogs_UnfinishedRestartBeforeTransaction_DeletesNothing` (real segment
  restart at the purge's seal-load hook, SQLite and PostgreSQL).
