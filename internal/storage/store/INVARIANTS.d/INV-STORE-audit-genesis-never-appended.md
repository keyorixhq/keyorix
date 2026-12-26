- **INV-STORE-audit-genesis-never-appended** A genesis row (hash version 4) is never written
  through the append path: `LogAuditEvent` and the flusher hash with `computeAuditEntryHash`, which
  has no version 4, and no file of this package but the restart transaction
  (`local_audit_segment_restart.go`) assigns `auditHashVersionGenesis`. Why:
  docs/adr-134-audit-segment-restart.md §5 (#4824). Guard: `TestAuditHashV4_GoldenVectors`,
  `TestAuditGenesisVersion_OnlyTheRestartWriterAssignsIt` (static; it does not see a literal 4 or
  another package's constant).
