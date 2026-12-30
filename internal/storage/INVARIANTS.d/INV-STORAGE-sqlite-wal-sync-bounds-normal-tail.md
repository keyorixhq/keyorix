- **INV-STORAGE-sqlite-wal-sync-bounds-normal-tail** At SQLite `storage.database.audit_durability:
  standard`, every audit batch committed on the `synchronous=NORMAL` read-audit connection is made
  durable within about `audit_sync_interval` (an fsync of the `-wal` file SQLite names for the main
  database), the task does no work while nothing is pending, never takes the audit chain lock, a
  SQLite lock or a connection, runs a final sync in `LocalStorage.Close` before any connection
  closes, and after three failed syncs in a row, or one sync that has not returned within three
  intervals (a stall: one ERROR, counted, no second fsync started behind it), stops every later
  batch from using the NORMAL connection until restart (fail closed to strict). Its status reader
  (`GET /system/info`) takes no lock the fsync holds, and `Close` never waits for a stalled fsync
  (it returns an error instead). A stalled fsync that returns later marks durable only the commits
  counted before it began, and audit stays strict. A tick that is late or missing is caught on the
  commit path: a batch that finds the oldest pending NORMAL commit older than four intervals (one
  SECURITY line) commits on the FULL pool until a tick completes on time (one SECURITY line back).
  It never writes, drops or reorders a row. Why:
  ADR-112 Amendment 8, Decision 1; without it the NORMAL tail is unbounded on a read-only workload
  (Amendment 7). The fsync covers every frame written before it in commit order (WAL-prefix
  argument), so it cannot open a gap or fork. A NORMAL attempt counts as pending even when it
  reported an error; a FULL audit batch clears only what was counted before it began. Guard:
  `internal/storage` `TestSQLiteWALSync_PowerCutAfterIdleKeepsTheReadAudits` (simulated power cut:
  `-wal` cut at the last fsync, chain verified at every frame cut; red before the task:
  `TestSQLiteNormalReadAudits_WithoutSyncTask_TailIsLostToAPowerCut`),
  `TestSQLiteWALSync_IdleDatabaseDoesNoSyncWork`, `TestSQLiteWALSync_FullCommitClearsThePendingState`,
  `TestSQLiteWALSync_CloseRunsAFinalSync`, `TestSQLiteWALSync_RepeatedFailureFailsClosedToStrict`,
  `TestSQLiteWALSync_HungFsyncFailsClosedWithinTheDeadline`,
  `TestSQLiteWALSync_StalledFsyncReturningLate`, `TestSQLiteWALSync_CloseDoesNotWaitForAHungFsync`,
  `TestSQLiteWALSync_PowerCutUnderSustainedLoadLosesAtMostOneInterval` (logical clock: a read
  audit every 10ms, the task ticked by hand every interval, a simulated cut every 50ms and before
  every tick: the oldest lost row is no older than the interval, no slack; its control
  `TestSQLiteWALSync_PowerCutLossBoundFailsWhenTheTaskTicksLate` ticks every two intervals and must
  break that bound; the bound assumes the task ticks on time),
  `TestSQLiteWALSync_KillMinus9LosesNothingAcknowledged`,
  `TestSQLiteWALSync_StalledTickFailsClosedToStrict`, `TestSQLiteWALSync_HealthyTickNeverLeavesNormal`
  (logical clock); `internal/storage/store` `TestSQLiteWALSyncTracker_PendingAndMarks`,
  `TestSQLiteWALSyncTracker_TickStall`. **Not covered**: a real power cut (pending e2e VM,
  dm-flakey), a disk or controller that acknowledges an fsync it did not perform, rows already pending
  while the host scheduler delays the sync goroutine (#6291 observed 260ms without a tick on a
  CPU-starved CI host): the tick-stall check runs only when the next audit batch commits, so with
  no further commit those rows wait for the next sync or FULL commit, and non-audit FULL commits clearing the pending state (they do make the frames durable;
  the task then issues one redundant fsync).
