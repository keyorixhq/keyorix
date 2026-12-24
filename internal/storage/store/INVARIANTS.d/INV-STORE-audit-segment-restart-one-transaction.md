- **INV-STORE-audit-segment-restart-one-transaction** `AppendAuditSegmentRestart`
  (`local_audit_segment_restart.go`) writes the restart record and the new segment's genesis row
  in one transaction under the audit chain lock, both or neither. The `audit_seals` row is swapped
  only from the value the record was planned on (a moved row is `ErrAuditSealsChanged`, nothing
  written), and a genesis insert that fails after the swap rolls the swap back. The genesis row is
  hash version 4 with its `prev_hash` bound to the deployment, segment and record digest, and its
  entry hash is computed over the row as stored. An incomplete restart (a zero event time included)
  is refused before the transaction. The writer is a `LocalStorage` method only, not on
  the storage interface. Why: docs/adr-134-audit-segment-restart.md §4.4 step 1 (#4824). Guard:
  `TestAppendAuditSegmentRestart_BothOrNeither`, `TestAppendAuditSegmentRestart_IncompleteRefused`,
  `TestPlanRestart_StoreWritesRestart_Restarted`
  (`internal/auditverify`, SQLite and PostgreSQL), `TestRestartChain_NoOnlineRoute` (`server/admin`).
