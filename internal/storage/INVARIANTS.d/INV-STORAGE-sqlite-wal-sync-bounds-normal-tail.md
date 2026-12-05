- **INV-STORAGE-sqlite-wal-sync-bounds-normal-tail** At SQLite `storage.database.audit_durability:
  standard`, every audit batch committed on the `synchronous=NORMAL` read-audit connection is made
  durable within about `audit_sync_interval` (an fsync of the `-wal` file SQLite names for the main
  database), the task does no work while nothing is pending, never takes the audit chain lock, a
  SQLite lock or a connection, runs a final sync in `LocalStorage.Close` before any connection
  closes, and after three failed syncs in a row stops every later batch from using the NORMAL
  connection until restart (fail closed to strict). It never writes, drops or reorders a row. Why:
  ADR-112 Amendment 8, Decision 1; without it the NORMAL tail is unbounded on a read-only workload
  (Amendment 7). The fsync covers every frame written before it in commit order (WAL-prefix
  argument), so it cannot open a gap or fork. A NORMAL attempt counts as pending even when it
  reported an error; a FULL audit batch clears only what was counted before it began. Guard:
  `internal/storage` `TestSQLiteWALSync_PowerCutAfterIdleKeepsTheReadAudits` (simulated power cut:
  `-wal` cut at the last fsync, chain verified at every frame cut; red before the task:
  `TestSQLiteNormalReadAudits_WithoutSyncTask_TailIsLostToAPowerCut`),
  `TestSQLiteWALSync_IdleDatabaseDoesNoSyncWork`, `TestSQLiteWALSync_FullCommitClearsThePendingState`,
  `TestSQLiteWALSync_CloseRunsAFinalSync`, `TestSQLiteWALSync_RepeatedFailureFailsClosedToStrict`,
  `TestSQLiteWALSync_KillMinus9LosesNothingAcknowledged`; `internal/storage/store`
  `TestSQLiteWALSyncTracker_PendingAndMarks`. **Not covered**: a real power cut (pending e2e VM,
  dm-flakey), a disk or controller that acknowledges an fsync it did not perform, and non-audit
  FULL commits clearing the pending state (they do make the frames durable; the task then issues
  one redundant fsync).
