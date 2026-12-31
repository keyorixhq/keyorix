- **INV-CORE-version-limit-prunes-in-the-write-tx** Every secret version is kept unless
  a version limit is set (`secrets.keep_versions`, or a project's `keep_versions`, which
  wins); a limit below 2 is refused, never clamped, by `Config.Validate`,
  `SetDefaultKeepVersions` and `SetProjectKeepVersions`. With a limit N, each write that
  creates a version (`UpdateSecret`, `RotateSecret`, `RollbackSecret`) removes the versions
  older than the newest N of that one secret in the same transaction that stores the new
  version, and writes `secret.versions_pruned` with the count through that transaction
  (`pruneVersionsOverLimitTx`), never a value. A failed removal or audit write stores no
  version and removes nothing. The limit is read before the transaction
  (`versionLimitFor`); a read fault removes nothing on that write. Under a deployment-wide legal
  hold the removal is skipped (`refuseUnderLegalHoldInTx` under the shared legal-hold lock): the
  write still commits with its new version and no old version is removed; a hold status that
  cannot be confirmed fails the write. Why:
  INFOSEC-VERSION-RETENTION-1 (decision DATA F14). Guard:
  `TestVersionLimit_DefaultKeepsEveryVersion`, `TestVersionLimit_GlobalPrunesExactlyTheOlderVersions`,
  `TestVersionLimit_ProjectValueWinsOverGlobal`, `TestVersionLimit_BelowTwoIsRefused`,
  `TestVersionLimit_FaultLeavesTheSecretAsItWas` (`internal/core`, SQLite and PostgreSQL),
  `TestValidate_KeepVersions_RefusesBelowTwoWithAReason` (`internal/config`),
  `TestPruneSecretVersions` (`internal/storage/store`, SQLite and PostgreSQL),
  `TestVersionLimitTrim_*` (`internal/core`, the hold ordering). Not covered:
  backups and archives taken earlier keep the versions they hold.
