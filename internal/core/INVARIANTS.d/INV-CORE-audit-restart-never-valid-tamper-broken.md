- **INV-CORE-audit-restart-never-valid-tamper-broken** A chain with a segment restart
  record (seal v 3, kind `restart`, `audit_seal_restart.go`, ADR-134) reads `restarted`,
  never `valid`, and `restarted` outranks `sealed` and `repaired` (`auditSealsStatus`,
  `fullAuditVerifyReport`). From the chain start every closed segment is re-read through
  `CommitAuditClosedSegment` and must match its newest commitment exactly (row count, tail
  id and entry_hash, rows_digest over every column, the break list and count), and the
  genesis row of each segment must be the lowest id after the closed tail with the derived
  prev_hash, event type and version 4 entry_hash; any difference reads broken. A walk seeded
  at a version 4 row is accepted only when the segment names it as the newest record's
  genesis (`pinAuditGenesisSeed`); one seeded inside a closed segment reads broken. A record
  of another deployment reads broken. accept-loss and repair refuse a restarted chain.
  The online and offline verifiers agree on every case. Why: AUDIT-RESTART-FORMAT-2, the
  server must read a restarted chain as the offline verifier does, never as clean. Guard:
  `audit_seal_restart_differential_test.go` (`TestDifferential_RestartSeal`,
  `TestRestartGenesisSeed_Pinned`, `TestAuditRestartShapeValid`).
