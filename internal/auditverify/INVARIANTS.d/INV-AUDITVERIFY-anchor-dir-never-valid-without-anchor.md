- **INV-AUDITVERIFY-anchor-dir-never-valid-without-anchor** With `Options.AnchorDirs`
  (`verify-audit --anchor-dir`), every file is authenticated under the supplied checkpoint key
  and each previous key, and under every seal list the trail holds; the newest by
  `HighWaterOrder` (seals first, then the count) is cross-checked exactly like `--anchor`,
  so a whole trail rolled back below it reads BROKEN. A file that claims the key version the
  supplied key signs under but authenticates under none of the trail's seal lists reads
  BROKEN (rolled back past an accepted loss, or altered). Directories with no file that
  authenticates (empty, another key epoch, not anchors), or no checkpoint
  key, give at most INDETERMINATE and every untrusted file is named in `AnchorDirNotes`.
  The command refuses (exit 3) a directory that is missing or cannot be read, and
  `--anchor-dir` together with `--anchor`/`audit.offline_anchor_path`. Why: ADR-127 §5.4,
  #5249. Guard: `TestAnchorDir_SnapshotRollback_Broken`, `TestAnchorDir_PerReplicaDirsMerged`,
  `TestAnchorDir_OnlyForeignEpoch_Indeterminate`, `TestVerifyAudit_AnchorDir_WholeFileRollback_Broken`,
  `TestRollbackProof_RestoredBeforeSeal_DetectedWithAnchorDir`,
  `TestAnchorRead_PreSealAndPostSealAnchors_NotBroken`.
