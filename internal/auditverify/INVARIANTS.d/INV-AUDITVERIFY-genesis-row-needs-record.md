- **INV-AUDITVERIFY-genesis-row-needs-record** A `hash_version` 4 row is a segment genesis row and
  exists only as the lowest id after the tail its authenticated restart record closed, with
  prev_hash `GenesisPrevHash(deployment, segment, record digest)` and the version 4 entry hash. A
  version 4 row with no record, a genesis that does not match its record, a missing genesis (not
  purged below an authenticated retention anchor) and any row between the tail and the genesis
  read BROKEN; every row after a genesis must carry a version. Why:
  docs/adr-134-audit-segment-restart.md §4.3, §6.1 (F13, F15). Guard:
  `TestRestart_Version4RowWithoutRecord_Broken`, `TestRestart_GenesisRules_Broken`,
  `TestRestart_RowBetweenTailAndGenesis_Broken`, `TestRestart_GenesisIsLowestIDAfterTail_IDGap_Restarted`,
  `TestHashVersion_NullAfterGenesis_Broken`, `TestHashVersion_Registry_UnknownAndReservedBroken`
  (restart_test.go); a genesis removed by a real retention purge:
  `TestPurgeRestarted_ClosedSegmentAndGenesisPurged_StaysRestarted` (`internal/core`, SQLite and
  PostgreSQL).
