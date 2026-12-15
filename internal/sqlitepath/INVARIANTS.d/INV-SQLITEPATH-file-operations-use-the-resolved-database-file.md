- **INV-SQLITEPATH-file-operations-use-the-resolved-database-file** A function that stats,
  opens, reads or copies the database named by `storage.database.path` resolves the path with
  `sqlitepath.DatabaseFile` first and acts on the returned file; it treats `isRealFile == false`
  (`:memory:`, `mode=memory`) as "no file", never as "missing file". Directories derived from
  the database (witness, restore journal, anchor directory) are derived from the resolved file,
  not from `filepath.Dir` of the raw string. Why: the raw string may be `file:/data/k.db?...`,
  which stats as NotExist while the server has the file open, so upgrade grace reported a live
  database as a fresh install, the backup free-space precheck was skipped, and the startup
  permission check waved a world-readable database through as first boot
  (SQLITE-PATH-FAMILY-1). Guard: `TestNoRawDatabasePathReachesAFileOperation` (static, whole
  repository, non-test files; a finding is fixed or listed with a reason in its own
  `rawpath_allow_<slug>_test.go`; `TestRawPathScanner` proves the scanner on a copy of the
  pre-fix `upgradegrace.Inspect`), plus the per-site tests `TestInspect_ExistingDatabaseIsNotFreshUnderAnyPathSpelling`,
  `TestPreflightBackupFreeSpace_RefusesUnderAnyPathSpelling`, `TestWitnessPathForDatabase_FollowsTheFileTheServerOpens`,
  `TestDir_*` (restorejournal) and `TestValidateFilePermissions_JudgesTheFileTheServerOpens`.
  The guard does not follow a path handed to another function as a parameter, and does not
  check directory derivations; those stay with the per-site tests, which include
  `admin restore` (`TestAdminRestore_SQLite_FileURIPath_*`,
  `TestAdminRestore_LoadedFileURIRefusesRollbackPastTheWitness`) and the data-directory lists of
  `recovery_sheet.go`, `boot_private_ca.go` and `tls_stepup.go`
  (`TestRecoverySheetDataDirs_FileURIDatabasePathProtectsTheRealDirectory`,
  `TestServerDataDirs_FileURIDatabasePathNamesTheRealDirectory`,
  `TestTLSDataDirs_FileURIDatabasePathNamesTheRealDirectory`).
