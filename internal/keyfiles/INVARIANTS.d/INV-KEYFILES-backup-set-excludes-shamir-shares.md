- **INV-KEYFILES-backup-set-excludes-shamir-shares** `BackupRegistry` (the key-file set
  `admin backup` archives and `admin restore` installs) is `Registry` minus exactly the
  Shamir share files of the primary provider and its fallbacks, in `Registry` order; `Registry`
  itself keeps the shares (permission checks and boot need them). An archive must never hold
  the shares, or it alone rebuilds the KEK. Why: FABLE-INFOSEC-CLAIMS-1 F1, decision D-A.
  Guard: `TestBackupRegistry_IsRegistryWithoutShamirShares` (backup_registry_test.go),
  `TestClaims_BackupArchive_ShamirShares_ArchiveAloneYieldsKEK` (server/admin).
