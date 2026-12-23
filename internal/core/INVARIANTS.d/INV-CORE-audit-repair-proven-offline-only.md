- **INV-CORE-audit-repair-proven-offline-only** A row repair is written only after
  `PlanAuditRowRepair` (`audit_seal_repair_plan.go`) has proven it. Every named row must exist and
  must not be a `system.audit_*` event. It must not lie inside or on the edge of an earlier seal,
  and must not be repaired already. Its certified hash comes from a signed pin: a pin on the row,
  or the next row's `prev_hash` under a pin further up with no sealed gap between. A pinned row
  that is not named must still match its pin. The original must recompute (the caller's
  `store.ComputeAuditEntryHash`) to the certified hash. The whole walk, with the named rows
  replaced by their originals, must be clean. An unfinished repair record is completed only by
  `RepairAuditRows` with the record's digest. A row not yet restored must still hold the recorded
  modified bytes and comes from the recorded copy. `accept-loss` refuses to complete a repair
  record. Only the columns the entry hash covers (and the two hashes) are written back:
  `request_id` is never hashed, and `machine_identity_id` is hashed only on a versioned
  (`hash_version` 3) row, so on such a row it is proven and written back with `hash_version`; on a
  legacy (NULL `hash_version`) row no copy proves it and the row keeps its current value. The row writer (`store.LocalStorage.RestoreAuditEventRow`) is not on the storage
  interface, and only the offline `admin audit repair-row` names the entry points. Why: ADR draft
  docs/adr-draft-audit-modified-row-repair.md §3 requirements 3-5, §5.1-5.3 (#4824). Guard:
  `TestRepairRow_Unpinned_Refused`, `TestRepairRow_OriginalHashMismatch_Refused`,
  `TestRepairRow_UnnamedSecondBreak_Refused`, `TestRepairRow_InsideEarlierSeal_Refused`,
  `TestRepairRow_ControlEvent_Refused`, `TestRepairRow_MachineIdentityFromCopy_RefusedOnV3`,
  `TestRepairRow_MachineIdentityChanged_RestoredOnV3`, `TestRepairRow_KeepUnprovenColumns_LegacyOnly`,
  `TestRepairRow_StoreWriter_LegacyMachineIdentityNotWritten`,
  `TestRepairRow_MachineIdentityFromCopy_PlanSaysKept`,
  `TestRepairRow_CrashAtEachStep_ReadsBrokenThenResumes`
  (SQLite and PostgreSQL), `TestRepairRow_NoOnlineRoute` (`server/admin`).
