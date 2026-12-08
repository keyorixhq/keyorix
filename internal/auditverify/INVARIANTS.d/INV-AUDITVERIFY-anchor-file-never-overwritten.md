- **INV-AUDITVERIFY-anchor-file-never-overwritten** `PublishAnchorFile` writes an anchor only
  under its ADR-127 §5.1 name, by an exclusive hard link from a synced temporary file (mode
  0600), then syncs the directory. An existing file with identical bytes is success; one with
  other bytes is an error and is left as it is. It never overwrites, renames over or deletes
  an anchor file and never creates the directory. The bytes are `MarshalAnchorBundle`, shared
  with `admin audit export-checkpoint`. Why: ADR-127 §5.1. Guard:
  `TestPublishAnchorFile_ExclusiveIdenticalBytesOnly`, `TestAnchorPublish_AfterCommitOnly`.
