- **INV-AUDITVERIFY-restarted-never-valid** A segment restart record in `audit_seals` (v 3,
  kind `restart`, ADR-134 §5) is parsed by `restartShapeValid`: kind restart, nothing of a loss
  or repair, two different people, a valid deployment id, segment ≥ 2, canon 1, a closed segment
  commitment with rows ≥ 1, a hex `rows_digest`, at most 1,000 listed breaks in ascending id order
  and `break_count` ≥ the list. Any other record version or canon version, or restart fields on a
  v 1 or v 2 record, is malformed and reads BROKEN, so an older reader never reads VALID. An
  intact restart is RESTARTED (exit 7), ranked VALID < REPAIRED < SEALED < RESTARTED <
  INDETERMINATE < BROKEN, never VALID, and lists every segment with its own verdict. Without the
  checkpoint key a restarted chain is BROKEN (exit 1). A record from another deployment is BROKEN.
  Why: docs/adr-134-audit-segment-restart.md §6, §8 (#4824). Guard:
  `TestRestart_ModifiedRow_Restarted`, `TestParseSeals_RestartV3_OlderParserRefuses`,
  `TestRestart_VerifyWithoutCheckpointKey_BrokenExit1`, `TestRestart_RecordFromOtherDeployment_Broken`,
  `TestVerdictOrder_RepairedBetweenValidAndSealed` (restart_test.go, repair_verdict_test.go, SQLite and PostgreSQL).
