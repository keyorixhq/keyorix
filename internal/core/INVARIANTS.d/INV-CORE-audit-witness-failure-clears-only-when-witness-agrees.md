- **INV-CORE-audit-witness-failure-clears-only-when-witness-agrees** A verification failure
  recorded with source `witness` (the host's high-water witness file certifies more than the
  database: an older database copy put back, or the file altered; 129-C11) is not cleared by a
  passing full verification job while the witness still certifies more
  (`clearAuditVerifyMarkers`, `auditWitnessAgrees`): a clean walk proves the rows, not that the
  database is the newest copy, and clearing it let the next checkpoint record it again, the
  status flapping between broken and valid. The job clears it once `auditWitnessAboveDatabase`
  finds nothing against the latest checkpoint under the current seal list (the witness was put
  back, or an accepted loss after it was sealed), or the witness file is absent (the next
  checkpoint replaces it, as before). The incremental cycle and the full-walk checkpoint path
  never clear it. Why: the witness flapping leftover of SESSION-FIX-AUDIT-WITNESS-1. Guard:
  `internal/core/audit_witness_full_job_test.go`
  (`TestAuditWitness_FailureSurvivesCleanFullJobUntilWitnessAgrees`), SQLite and PostgreSQL.
  Not covered: a database or seal-record read error while comparing keeps the failure (fail
  closed) with no test of its own; deleting the witness file still lets the next passing full
  job clear the failure, as a deleted witness already let the next checkpoint replace it.
