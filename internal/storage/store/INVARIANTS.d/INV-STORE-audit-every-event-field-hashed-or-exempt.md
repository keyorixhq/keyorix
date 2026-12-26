- **INV-STORE-audit-every-event-field-hashed-or-exempt** Every field of `models.AuditEvent`
  changes `computeAuditEntryHash` of a row at the current hash version, or is on the commented
  `auditEntryHashExempt` list (today `ID`, `RequestID`, and `PrevHash`/`EntryHash`, the link and
  the output), and an exempt field does not change it. A new field with neither fails. Why:
  ADR-029 (every content field is tamper-evident); INFOSEC-AUDIT-VERIFY-1 found no guard for a
  new field. Guard: `TestAuditEntryHash_EveryFieldHashedOrExempt` (reflection over the struct).
  Not covered: the Postgres-side copy of the encoding (`auditLinkedInsertSQL`).
