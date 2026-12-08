- **INV-AUDITVERIFY-anchor-dir-never-valid-without-anchor** With `Options.AnchorDirs`
  (`verify-audit --anchor-dir`), the newest anchor that authenticates under the supplied
  checkpoint key and the trail's current seal list is cross-checked exactly like `--anchor`,
  so a whole trail rolled back below it reads BROKEN. Directories with no file that
  authenticates (empty, another key epoch, another seal list, not anchors), or no checkpoint
  key, give at most INDETERMINATE and every untrusted file is named in `AnchorDirNotes`.
  The command refuses (exit 3) a directory that is missing or cannot be read, and
  `--anchor-dir` together with `--anchor`/`audit.offline_anchor_path`. Why: ADR-127 §5.4,
  #5249. Guard: `TestAnchorDir_SnapshotRollback_Broken`, `TestAnchorDir_PerReplicaDirsMerged`,
  `TestAnchorDir_OnlyForeignEpoch_Indeterminate`, `TestVerifyAudit_AnchorDir_WholeFileRollback_Broken`.
