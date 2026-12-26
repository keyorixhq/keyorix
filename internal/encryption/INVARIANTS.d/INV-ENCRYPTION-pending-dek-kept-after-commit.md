- **INV-ENCRYPTION-pending-dek-kept-after-commit** Once a DEK-sweep rotation's transaction has
  committed, or may have (a failed COMMIT, a panic after it), `dek.key.pending` is the only copy
  of the DEK the rows are under, and nothing deletes or overwrites it except
  `RecoverInterruptedRotation(db)`, which promotes it when the redo marker committed. A start
  never deletes it otherwise: with no marker it refuses (`ErrPendingDEKWithoutDEKEpoch`) when the
  database records no key material (no DEK/KEK epoch, DEK creation time, rotation protocol or
  redo marker row in `system_metadata` (`keyMaterialMetadataKeys`), no encrypted row: a wrong DSN,
  an unmounted data volume, a database without schema or only just migrated; the migration markers
  and the `key_dir_lock` row that the boot writes before encryption starts do not count, #6101),
  and it moves the file aside to
  `dek.key.unbound-pending-<UTC stamp>` when the database is in use (a marker for another DEK,
  remote storage, or a database another key directory uses); the DEK epoch refusal then names
  that file (KEYS-ROTATE-FIX-1 item 1). `RotateDEKWithSweep` keeps it on a failed pending→active rename and on
  `errSweepOutcomeUnknown`; every key-writing admin command (rotate, upgrade-aad, rotate-kek,
  migrate-provider: `internal/encryptionops` `openKeyWriter`) runs that recovery under the
  exclusive key lock before it touches the key files. Before REVIEW-COVERAGE-2 the rename-failure
  path removed the file, upgrade-aad and rotate-kek called a bare `CleanPendingDEK`, and
  migrate-provider's re-wrap overwrote it; each lost every swept row. Guard:
  `rotate_post_commit_failure_test.go:TestRotateDEKWithSweep_RenameFailsAfterCommit_NewDEKRecoverable`,
  `:TestKeyManagerRotateDEKWithSweep_OutcomeUnknownKeepsPending`,
  `internal/encryptionops/review_coverage_test.go:TestKeyWriters_AfterInterruptedRotation_NewDEKSurvives`,
  `pending_dek_cleanup_guard_test.go:TestCleanPendingDEK_OnlyBehindTheRedoMarker` (no new bare
  caller), `pending_dek_start_other_db_test.go:TestStart_OtherDatabaseKeepsCommittedRotationPendingDEK`
  (a start against another database), `server/pending_dek_wrong_db_boot_test.go:TestBoot_PendingDEKOnFreshlyMigratedWrongDatabaseRefused_SQLite`
  and `:TestBoot_PendingDEKOnFreshlyMigratedWrongDatabaseRefused_Postgres` (the real boot order
  against a freshly migrated database, KEYS-ROTATE-REAL-BOOT-1). **Not covered**: a pending file removed by path or overwritten by a new writer outside
  these commands (the source guard matches `CleanPendingDEK` calls only); the sweep's
  `os.Rename` is not behind the `durableRename` fault seam, so `FuzzFaultInjectedOperations`
  does not reach it.
<!-- section: Crash consistency (write-pending → rename → fsync) -->
