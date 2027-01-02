### Security
- **The SQLite server compares the database with its audit high-water witness at start.** A
  database that holds fewer certified audit events than the host's `.audit-highwater-witness`
  file (an older copy put back, or committed transactions lost from a damaged write-ahead log
  after a crash) used to read as sound until the next checkpoint write, a schedule interval
  later. The start now makes the checkpoint write's comparison before serving: a `SECURITY`
  line, a recorded verification failure with its `system.audit_chain_verification_failed`
  event, `keyorix_audit_verify_failure_recorded` at 1 and status `BROKEN`. The server still
  starts and serves; the cost is a few reads by key. PostgreSQL is unchanged. Runbook:
  `docs/operator/audit-chain-break-runbook.md` section 4g.
