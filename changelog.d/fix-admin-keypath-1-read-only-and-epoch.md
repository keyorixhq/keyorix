### Security
- **Admin commands run with core dumps disabled.** `keyorix-server admin` applies the server's memory hardening (RLIMIT_CORE=0, non-dumpable on Linux) before any subcommand runs; before this, rotate, rotate-kek, migrate-provider, backup and restore could crash into a core file holding the passphrase, the KEK and the DEK. Guarded by `TestAdminExecute_AppliesMemoryHardeningBeforeTheCommand` and `TestAdminExecute_HardeningSeamIsTheServerHelper`.
- **A committed DEK rotation shreds the migrate-provider backups of the old DEK.** `<dek_path>.migrate-backup.*` (the superseded DEK under an older KEK or provider) is removed with `securefiles.SecureDeleteFile` after `admin encryption rotate` and after boot recovery of a committed rotation; a failed rotation keeps them.

### Fixed
- **Read-only admin commands no longer create key files.** `admin backup`, `admin audit export-checkpoint-key` (and accept-loss, repair-row), `admin encryption status`, `validate`, `rotate --dry-run`, `key-secret export`, `auth-encryption status`, `auth-encryption validate` and the TLS step-up fail on a missing salt, DEK or wrapped KEK, naming each file, instead of generating it. Upgrade note: `docs/upgrading.d/admin-key-readers-and-backup-epoch.md`.
- **`admin backup` refuses a database migrated by a newer binary.** A recorded `schema_epoch` above the binary's is refused before the archive exists; the archive would have lacked the newer tables and restored "successfully".

### Testing
- `TestReadOnlyAdminCommands_EmptyOrPartialKeyDir_RefuseAndCreateNothing` runs every read-only admin command through `Execute` on an empty key directory and on a DEK without its salt, and asserts that nothing is created; `TestAdminBackup_DatabaseSchemaNewerThanBinary_RefusedNoArchive`, `TestRefuseSchemaNewerThanBinary`, `TestRotateDEKWithSweep_Committed_ShredsMigrateBackups`, `TestRecoverInterruptedRotation_Promote_ShredsMigrateBackups`.
