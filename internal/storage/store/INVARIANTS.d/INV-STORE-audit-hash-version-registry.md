- **INV-STORE-audit-hash-version-registry** Every audit append writes `hash_version` 3,
  whatever the caller set, and hashes `machine_identity_id` with it (presence byte, so
  NULL and 0 differ). The verifier reads each row's version from the row: NULL is a
  legacy row (v2, else the pre-#1452 trial), 3 is v3, and every other value (1, 2, 4, 5,
  anything) is BROKEN. A NULL row after a versioned row, a version on an unchained row,
  and a NULL row after a versioned segment seed are BROKEN, and the encoding migration
  refuses such a chain. Why: a database writer must not swap or null the machine actor,
  or downgrade new rows to the unhashed form (ADR-029 amendment "hash version 3").
  Guard: `TestAuditHashV3_GoldenVectors`, `TestAuditHashV3_AppendStampsVersion`,
  `TestAuditHashV3_CaseMatrix`, `TestAuditHashV3_SegmentSeededFromV3RowRefusesNull`,
  `TestAuditHashV3_MigrateRefusesRegistryBreak`, `TestAuditChain_MachineIdentityIDIsHashed`.
