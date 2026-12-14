- **INV-ADMIN-backup-source-chain-checked** `admin backup` runs the `verify-audit` walk over the
  source database, with the checkpoint key of the KEK it unwrapped and the configured offline
  anchor, before the archive file is created (`checkBackupSourceChain`,
  `server/admin/backup_chain_check.go`). By default a BROKEN chain, or a walk that cannot run, is a
  WARNING on stderr and the backup is taken (exit 0); with `--require-valid-chain` anything but
  VALID refuses with a non-zero exit and no archive written. On PostgreSQL the walk uses its own
  connection, not the backup's snapshot. On SQLite the walk (and `admin verify-audit` on the
  configured database) opens the file the server opens: `storage.database.path` through
  `sqlitepath.DatabaseFile` (`configuredSQLiteDatabaseFile`), so a `?_pragma=...` suffix is not
  read as part of the file name (#5539). Why: TRIAGE-3 T09 (Andrei chose option b on 2026-12-04):
  a backup of a broken chain was taken silently. Guard:
  `server/admin/backup_require_valid_chain_test.go`
  (`TestAdminBackup_BrokenChain_WarnsByDefault_RefusesWithRequireValidChain_SQLite`,
  `TestAdminBackup_BrokenChain_WarnsByDefault_RefusesWithRequireValidChain_Postgres`,
  `TestAdminBackup_ValidChain_PassesRequireValidChain_SQLite`,
  `TestAdminBackup_ValidChain_PassesRequireValidChain_Postgres`,
  `TestAdminBackup_IndeterminateChain_RefusedOnlyWithRequireValidChain_SQLite`,
  `TestAdminBackup_UnverifiableChain_WarnsByDefault_RefusesWithRequireValidChain_SQLite`,
  `TestAdminBackup_UnverifiableChain_WarnsByDefault_RefusesWithRequireValidChain_Postgres`),
  `server/admin/backup_chain_dsn_suffix_test.go`
  (`TestAdminBackup_DSNSuffixPath_ValidChain_PassesRequireValidChain_SQLite`,
  `TestAdminBackup_DSNSuffixPath_BrokenChain_RefusesWithRequireValidChain_SQLite`,
  `TestVerifyAudit_DSNSuffixPath_ConfiguredDatabase_SQLite`).
