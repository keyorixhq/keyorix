- **INV-CORE-accept-loss-anchor-dir-witness** `accept-loss` treats its anchor directories (the
  configured `audit.anchor_publication.dir`, read whether or not `--anchor-dir` is given, plus
  every `--anchor-dir`; a flag adds a directory and never replaces the configured one, and an
  empty `--anchor-dir` refuses) as a witness outside the database and never writes to them: the
  newest anchor that authenticates under the current key and the full seal list counts in
  "certified before the loss" (a cut head it certifies must be named, the file and head named
  in the refusal); every authenticated directory anchor (any seal list the database holds,
  not only the newest) is a pin, so a row it certified that still exists with another hash
  refuses as a rewrite instead of being sealed as unpinned; an anchor claiming the current key version that authenticates under no seal
  list the database holds refuses as a rollback (the export carries no binding, so an altered
  file reads the same); a missing or unreadable directory, or an unreadable anchor file,
  refuses naming the path and the setting or flag; a configured directory with no anchor file
  refuses while the trail carries `system.audit_anchor_publication_enabled` (publication was
  on, so an empty directory is evidence, as the server reads it at start); anchors under another key version, under an earlier seal list, or
  that do not parse are reported and never a refusal; in a resume, an anchor under the current
  seal list is a sealed certification the re-run must not lower. No file in a directory is
  created, renamed or removed while it is read as the witness; the one write is after the
  acceptance (ANCHOR-TAILS-L7): the new checkpoint is published into the configured
  `audit.anchor_publication.dir` the way a server publishes (one new file, read under the new
  seal list first, skipped while it reads BROKEN, a failure warned and never undoing the
  acceptance), also when that directory is passed as `--anchor-dir`; directories that are not
  the publication directory are never written. `admin restore` reads the same directories
  (configured plus `--anchor-dir`) under the same refusals, with the archive's trail as the
  one searched for the marker. Why: ADR-129 §3 items 2, 4, 5, §5.1 and §5.2 (PostgreSQL has no
  host witness file). Guard: server/admin `TestAcceptLoss_AnchorDir_IsTheWitness`,
  `TestAcceptLoss_ConfiguredAnchorDir_IsTheWitnessWithoutFlag`,
  `TestAcceptLoss_ConfiguredAnchorDir_FlagDoesNotReplaceIt`,
  `TestAcceptLoss_ConfiguredAnchorDir_FailClosed`,
  `TestAdminRestore_ConfiguredAnchorDir_OlderArchiveRefusedWithoutFlag`,
  `TestAdminRestore_ConfiguredAnchorDir_FlagDoesNotReplaceIt`,
  `TestAdminRestore_ConfiguredAnchorDir_FailClosed`,
  `TestRollbackRestore_ServerReadsBrokenUntilAcceptLoss`,
  `TestAcceptLoss_AnchorDir_MissingOrUnreadable_Refused`,
  `TestAcceptLoss_AnchorDir_ForeignEpochOnly_NoteNotRefusal`,
  `TestAcceptLoss_AnchorDir_SealListNotHeld_RefusedAsRollback`,
  `TestAcceptLoss_AnchorDirs_TwoReplicaDirsNewestWins`,
  `TestAcceptLoss_AnchorDir_NeverWritesOrRemovesFiles`,
  `TestAcceptLoss_PublishesItsCheckpoint_RestoreAnchorDirSeesIt`,
  `TestAcceptLoss_PublicationFailure_WarnsAndStillAccepts` (SQLite and PostgreSQL);
  `TestAuditSeal_ResumeRefusesRollbackBelowDirAnchor`,
  `TestAuditSeal_DirAnchorBeforeEarlierSealNotCounted`,
  `TestAuditSeal_DirAnchorPinsRewrittenPrefix` (audit_seal_anchor_dir_test.go).
