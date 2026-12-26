- **INV-CORE-retention-cutoff-database-clock** On PostgreSQL every retention purge measures its
  cutoff against the database's clock, never the clock of the replica that runs it: the audit
  purge (`PurgeAuditLogs`, read inside its transaction), the soft-delete purge and the
  compliance-record purge (their scheduler jobs take the instant from `RetentionNow`), and the
  per-secret purge date and override check in `PurgeDeletedSecretsBefore`
  (`storage.DatabaseNow`). The core adds the core clock's offset from the host clock, which is
  zero in production (it keeps a test's frozen clock frozen). An unreadable database clock fails the purge; it never falls back to
  the host clock. SQLite keeps the host clock (the database runs on that host). Why:
  FABLE-INFOSEC-HA-1 F2, decision D4 (one replica whose clock ran 40 days ahead deleted audit
  rows written that day, and the sanctioned-purge anchor made it look valid). Guard:
  `audit_purge_database_clock_test.go` (`TestAuditPurge_ReplicaClockAheadKeepsRowsInsideWindow_Postgres`
  pg-gated, `TestAuditPurge_SQLiteKeepsHostClock`), `retention_clock_test.go`
  (`TestRetentionNow_ClockSource`),
  `internal/storage/store/local_database_now_test.go`
  (`TestPurgeDeletedSecretsBefore_HostClockAheadIgnoredOnPostgres`, `TestDatabaseNow`) and
  `server/retention_cutoff_clock_guard_test.go:TestRetentionPurgeCutoffsUseTheDatabaseClock`
  (every server function calling a caller-cutoff purge takes `RetentionNow` and reads no
  `time.Now`). Not covered: a cutoff computed in another function and passed in; the database
  server's own clock being wrong.
