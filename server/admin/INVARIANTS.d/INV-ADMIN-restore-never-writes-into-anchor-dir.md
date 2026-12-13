- **INV-ADMIN-restore-never-writes-into-anchor-dir** `admin restore` never writes into an
  `--anchor-dir` (ADR-129: nothing is written to an anchor directory). An anchor directory that
  is the same directory (equal path, a symlink, a bind mount or another case spelling on a
  case-insensitive filesystem: `sameDir`) as one restore writes into (the database's directory
  for SQLite, a key file's, the restore journal's) is refused with "restore writes into"
  (`readRestoreAnchorDirs` / `refuseWriteDirsAsAnchorDirs`). The refusal runs BEFORE the
  database server lock is taken (`refuseRestoreIntoAnchorDirs` in `runAdminRestore`), because
  `acquireDatabaseLock` creates `<db>.server.lock` beside the database: taking it first would
  already write into the directory the refusal protects. The directory is byte-identical
  afterwards, lock files included. `--recover` does not read anchor directories and is not
  covered. Why: an anchor is the reference that outlives the database; a restore that writes
  there could replace or hide it (RESTORE-ANCHOR-SAMEDIR-1, RESTORE-TAILS-2). Guard:
  `TestAdminRestore_AnchorDir_SameAsDatabaseDir_NoLockFile`,
  `TestAdminRestore_AnchorDir_SpelledThroughSymlink_Refused`,
  `TestAdminRestore_AnchorDir_SpelledWithOtherCase_Refused`, `TestSameDir`
  (`server/admin/restore_anchor_samedir_test.go`; the first three list the directory before and
  after and fail on any new entry, `*.lock` included).
