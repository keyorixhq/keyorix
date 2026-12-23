### Documentation

- ADR-134 (Proposed): restarting a broken audit chain with a signed segment marker for the breaks
  that neither `admin audit accept-loss` nor `admin audit repair-row` can take (#4824). The closed
  segment keeps reporting its break, the deployment reads `RESTARTED` and never valid again, and
  checkpoints resume. Design only; the audit-chain-break runbook, known limitations and pilot
  runbook gaps point at it.

### Testing

- No code change. The ADR lists the red-first tests the implementation sessions must land on
  SQLite and PostgreSQL.
