- **INV-STORAGE-periodic-sqlite-integrity-check** A running SQLite server checks its file with
  `PRAGMA integrity_check` every `storage.database.integrity_check_interval` (default 168h, 0 is
  off, below 1h refused; first run one hour after start, or one interval if shorter), off the
  request path, and a finding never stops it. `sqliteintegrity.CheckTableByTable` runs, in the
  server process, with `Options{NoPreRead: true}` (no separate read of the file, which would drop
  the process's SQLite file locks; `admin validate` keeps the pre-read), then runs
  `integrity_check(<table>)` for sqlite_schema and every table, each in its own read on its own
  read-only connection (`mode=ro`, `query_only`), with a pause between tables; it gives up, as
  "gave up" and never as a pass, when the `-wal` grows by more than 64 MB during one table; a second
  check while one runs is refused; cancelling its context (shutdown) stops it and records nothing.
  It writes nothing. `server/scheduler_sqlite_integrity.go` logs the outcome, publishes
  `keyorix_sqlite_integrity_check_last_result` / `_last_run_timestamp_seconds` /
  `_duration_seconds` on the authenticated registry, and `KeyorixSQLiteIntegrityCheckFailed` fires
  on damage. Why: before DB-INTEGRITY-1 nothing ever ran integrity_check, so a damaged page was
  found only by the request that hit it. Guard: `internal/storage/sqliteintegrity`
  `TestCheckTableByTable_FindsOneFlippedBitPerPageKind`, `TestCheckTableByTable_HealthyPasses`,
  `TestCheckTableByTable_WritesNothing`, `TestCheckTableByTable_GivesUpWhenTheWALGrows`,
  `TestCheckWatchingWAL_InterruptsARunningRead`, `TestCheckTableByTable_StopsOnCancel`,
  `TestCheckTableByTable_NeverTwoAtOnce`, `TestTableByTable_WhatThePerTableFormCovers`;
  `server` `TestRunSQLiteIntegrityCheck_*`,
  `TestRunSQLiteIntegrityCheck_KeepsTheProcessSQLiteLocks`,
  `TestSQLiteIntegrityCheck_RealBinary_DamageFoundAndSecretsStillServed` (real binary: damage in
  one table found on the live file while a stored secret is still read back and a new one
  written); `internal/config` `TestEffectiveSQLiteIntegrityCheckInterval`. **Not covered**: pages
  that belong to nothing (in no b-tree, not on the freelist) — only the whole-database check of
  `admin validate` finds those; and no form of integrity_check sees every changed byte, only
  structural damage.
