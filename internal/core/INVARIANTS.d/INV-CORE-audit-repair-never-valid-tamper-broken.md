- **INV-CORE-audit-repair-never-valid-tamper-broken** A repaired audit row
  (`audit_seal_repair.go`) is recorded as a v 2 record of kind `repair` in the same `audit_seals`
  list as accepted losses: same seq/prev chain, MAC domain, checkpoint binding and state seal
  count, named by one in-chain `system.audit_row_repaired` event (an event naming a record of the
  other kind is a replaced record). `ApplyAuditRowRepair` writes record, row, event, checkpoint and
  high-water mark, state, in that order, and refuses before writing anything a request a verifier
  would reject, one person in both roles, an original whose hash is not the certified one, an
  `system.audit_*` control event, a row already repaired or inside an accepted loss, and an
  untrusted seal list; after the restore each row must carry its certified hash. The walk
  (`walkAuditChain`) checks every repaired row still carries its certified hash, so a row changed
  again after its repair reads broken at its id even when every later hash was recomputed. A chain
  whose records are all repairs reads `repaired` on every view (full, incremental, job, posture
  with `chain_verified: false`), one with any accepted loss `sealed`; never `valid`. Why: ADR
  draft docs/adr-draft-audit-modified-row-repair.md §3, §5.3-5.4 (#4824). Guard:
  `TestRepairRow_ProvenOriginal_RepairedNeverValid`, `TestRepairRow_Refused_WritesNothing`
  (SQLite and PostgreSQL), and the differential cases in
  `internal/auditverify/repair_differential_test.go`.
