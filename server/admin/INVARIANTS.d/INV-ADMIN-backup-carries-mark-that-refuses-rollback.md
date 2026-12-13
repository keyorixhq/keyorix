- **INV-ADMIN-backup-carries-mark-that-refuses-rollback** An `admin backup` of a store with a
  signed audit checkpoint records that checkpoint's high-water mark in the archive, and restoring
  it leaves the host a witness file carrying it, so a later `admin restore` of an older archive is
  refused as a rollback without `--allow-rollback` — with the host's database in place, and also
  when the database is lost and only the witness is left. Why: a fresh-directory round trip cannot
  tell an archive with no mark from a good one (oracle-health plant
  `admin-backup-highwater-dropped`, missed until this guard). Guard:
  `server/admin/backup_roundtrip_rollback_oracle_test.go` (`oracleRolledBackRestore`, run by
  `FuzzBackupRestoreRoundTrip`; SQLite always, Postgres pg-gated on `KEYORIX_TEST_PG_DSN`).
  Not guarded here: anchor directories, sealed trails (accept-loss), forged marks or witnesses,
  and a SQLite database path containing `#`, where the destination-database comparison is skipped
  (`docs/findings/2026-12-11-FINDING-restore-guards-skip-hash-db-path.md`, open).
<!-- section: Backup and restore -->
