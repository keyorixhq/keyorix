- **INV-CORE-audit-integrity-notice-never-silent** `AuditIntegrityNotice` (`audit_integrity_notice.go`)
  answers nil only when the seal row holds no restart record, or every closed segment is clean or
  was purged whole. A restart record that does not authenticate under the current checkpoint key
  (or no checkpoint key) gives a notice with `Unauthenticated: true` and no segment range, never
  nil and never a range read from an unauthenticated record; a seal row that cannot be read is an
  error, which every audit-event response (`GET /audit/logs|search|export|export.csv`) turns
  into a 500, never into a response without the notice. The evidence pack carries the same
  result and degrades its posture when it cannot be read. Why: ADR-134 D7, §6.4: once a restart
  has switched the tamper alarm off, the notice is the only thing that tells a reader that rows
  are not verified. Guard: `TestAuditIntegrityNotice_ForgedRecordNamesNothingButSaysSo`,
  `TestAuditIntegrityNotice_NoCheckpointKeySaysSo`, `TestAuditIntegrityNotice_NilWhenNeverRestarted`,
  `TestEvidencePack_CarriesSegments`, and `TestAuditList_ClosedSegmentNotice` /
  `TestAuditExport_ClosedSegmentNotice`, `TestAuditList_UnreadableSealRowIsAnErrorNotASilentOmission`
  (`server/http/handlers`).
