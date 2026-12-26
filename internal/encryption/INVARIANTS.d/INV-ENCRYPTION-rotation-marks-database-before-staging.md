- **INV-ENCRYPTION-rotation-marks-database-before-staging** `RotateDEKWithSweep` records the
  rotation protocol (`recordDEKRotationProtocol`, a `keyMaterialMetadataKeys` row) in its
  database, committed on its own, before it stages `dek.key.pending`. So the database a rotation
  ran against always holds key material once that file exists, even when no server has started
  on it yet (`admin encryption rotate` right after init), and a crash between the staging and the
  sweep commit is settled at the next start like any uncommitted rotation (the file is moved aside
  to `dek.key.unbound-pending-<UTC stamp>`, the old DEK stays active) instead of being refused as
  another database's staged key (`ErrPendingDEKWithoutDEKEpoch`, which stays for a database that
  really records nothing: `INV-ENCRYPTION-pending-dek-kept-after-commit`). Found by
  `FuzzCrashpoint` (server/faultops, ops [4] on a database with no secret, cut after the first
  sweep statement). Guard:
  `rotate_unserved_db_crash_test.go:TestRotateDEKWithSweep_KillAfterPendingWrite_UnservedEmptyDB_StartRecovers`,
  `server/faultops/testdata/fuzz/FuzzCrashpoint/rotation-on-unserved-empty-db-cut-before-commit`.
  **Not covered**: PostgreSQL (the regression test and the fuzz seed run on SQLite; the write is
  the same `recordDEKRotationProtocol` call the PostgreSQL start uses).
<!-- section: Crash consistency (write-pending → rename → fsync) -->
