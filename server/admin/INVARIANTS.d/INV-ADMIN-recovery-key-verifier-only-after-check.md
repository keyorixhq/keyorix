- **INV-ADMIN-recovery-key-verifier-only-after-check** On a terminal, `keyorix-server admin
  recovery-key rotate` (without `--recipient` or `--recovery-key-file`) stores the new key's
  verifier only after the
  operator has typed one randomly chosen group of the key back from the copy they stored
  (`server/admin/recovery_key_ceremony.go`, ADR-108 Amendment 1). Every other ending (end of
  input at any prompt, three wrong groups, 15 minutes idle, SIGINT/SIGTERM/SIGHUP, the stored
  record changing during the ceremony, a storage error) leaves `recovery_key_records` as it was,
  so the previous key still works, and deletes every recovery sheet the run wrote. A sheet is
  never written inside one of the server's data directories (every directory a path-typed
  config field names: config, database, key material including Shamir shares and provider
  fallbacks, TLS and certificate files, `*_FILE` secrets, and the directories Keyorix writes
  for others such as audit anchor publication, SIEM spool and evidence output; compared after
  resolving symlinks), never over an existing name, is mode 0600, synced and read back before the
  ceremony goes on. Why: rotate used to store the verifier first and print the key after, so a
  key nobody had written down became the only one that worked. Guard:
  `recovery_key_ceremony_abort_test.go` (`TestRotateCeremony_AbortBeforeCheck_StoresNothing`),
  `recovery_key_ceremony_test.go` (signal, timeout, storage failure, success),
  `recovery_sheet_test.go` (`TestWriteRecoverySheet_RefusesDataDirectories`,
  `TestWriteRecoverySheet_Cases`, and `TestRecoverySheetDataDirs_EveryPathField`, which fails on
  a new `*Path`/`*File`/`*Files`/`*Dir`/`*Dirs` config field until it is refused or exempted
  with a reason). Without a terminal, or with a
  destination flag, see `INV-ADMIN-recovery-key-rotate-delivers-before-storing`.
