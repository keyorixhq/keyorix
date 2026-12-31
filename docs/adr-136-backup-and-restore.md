# ADR-136: Backup and restore (as built)

**Status:** Proposed. Part A describes the code on main as built, including the restore decisions of 2026-12-25 (Andrei: REDTEAM D-2, DATA F4, AUDIT D3, FABLE-INFOSEC-ASBUILT-1 decisions 2 (a) and 3 (b)), which are now built. Nothing is decided and not built yet. Open decisions 3 and 4 are not decided here.
**Date:** 2026-12-24, updated 2026-12-31
**Related:** ADR-097 (schema epoch), ADR-129 (external anchors), ADR-138 (key-set integrity), ADR-144 (key envelope), `docs/design-b3-backup-v2.md`, `docs/security/threat-models/backup-restore.md`, `docs/operator/restore-failure-modes.md`, `docs/operator/key-rotation-runbook.md`, `docs/operator/known-limitations.md`.

## Context

`keyorix-server admin backup` and `admin restore` are covered by a design note and a threat model, but no ADR records what the commands do: what goes into an archive, what a backup refuses, and what a restore may install. The rules live in `server/admin/backup.go`, `server/admin/restore.go`, the `server/admin/backup_*_guard.go` and `server/admin/restore_*.go` files, and `internal/backupfmt`. This ADR writes down the code on main and names the test that pins each rule.

"No test found" means no test pins that rule today.

## Decision

### Part A: as built

#### A1. What an archive holds

| Rule | Where | Pinned by |
|---|---|---|
| Format v2 is a logical archive: `MANIFEST.json`, then one NDJSON entry per table in `RestoreOrder()`, then the key files. | `internal/backupfmt/writer.go`, `internal/backupfmt/order.go` | `server/admin/backup_column_coverage_guard_test.go:TestEveryBackedUpColumnIsMappedOrAllowlisted` (every column of every backed-up model is mapped or allowlisted) |
| The table list is `storage.AllModels()`. It includes sessions, login attempts, password history, dynamic-secret leases and WebAuthn ceremony state. | `internal/storage/all_models.go` | `server/admin/backup_column_coverage_guard_test.go:TestEveryBackedUpColumnIsMappedOrAllowlisted` |
| The archive holds every file of the key-file registry except the Shamir share files (`keyfiles.BackupRegistry`), each with a SHA-256 in the manifest. Restore needs the shares already on the target. | `readKeyFilesForBackup` in `server/admin/backup.go`; `internal/keyfiles` registry; `refuseMissingShamirShares` in `server/admin/restore.go` | `server/admin/backup_shamir_shares_test.go:TestAdminBackupRestore_ShamirSharesStayWithHolders`, `internal/keyfiles/backup_registry_test.go:TestBackupRegistry_IsRegistryWithoutShamirShares`. No test found for the per-file hash itself. |
| The data comes from one snapshot. On PostgreSQL one REPEATABLE READ transaction covers the whole backup. On SQLite the exclusive database lock provides consistency. | `server/admin/backup.go` | No test found. |
| The manifest records backend, creation time, schema epoch, tables, key files, an optional audit checkpoint bundle and optional dangling references. It is signed with HMAC-SHA256 under a key derived from the KEK (`auditverify.DeriveBackupManifestKey`). | `internal/backupfmt/manifest.go`, `internal/backupfmt/manifest_sign.go` | `internal/backupfmt/manifest_sign_test.go:TestSignManifest_ThenVerifySucceeds`, `internal/backupfmt/manifest_sign_test.go:TestVerifyManifestSignature_ExhaustiveSingleByteTamper` |
| The archive has no encryption of its own. Secret values in it stay encrypted under the DEK. The key files in it are the wrapped DEK and the files that wrap it. | `server/admin/backup.go` | No test found. |
| The output file is created with `O_CREATE\|O_EXCL`, mode 0600. An existing file is never overwritten. A partial archive is removed when the database lock is lost. | `server/admin/backup.go` | `server/admin/backup_lock_lost_test.go:TestAdminBackup_SQLiteLockLostMidStream_RemovesTheArchive` (lost lock). No test found for `O_EXCL`. |
| The rollback witness (the audit high-water mark) is never put in the archive. | `internal/backupfmt` | `internal/backupfmt/witness_exclusion_test.go:TestBackupArchive_NeverContainsAuditHighWaterWitness` |

#### A2. What a backup refuses

These run before the output file is created.

| Rule | Where | Pinned by |
|---|---|---|
| Refuses while a key rotation is pending, or in the rotate-kek window between the two key-file renames. | `refusePendingKeyRotation`, called from `readKeyFilesForBackup` | `server/admin/backup_pending_rotation_test.go:TestAdminBackup_RefusedWhileARotationIsPending`, `server/admin/backup_pending_rotation_test.go:TestAdminBackup_RefusedInTheRotateKEKHazardWindow` |
| Refuses a key directory whose DEK is behind the database's DEK epoch. | `refuseBackupDEKBehindDatabase` in `server/admin/backup_dek_epoch_guard.go` | `server/admin/backup_dek_epoch_guard_postgres_test.go:TestRefuseBackupDEKBehindDatabase_Postgres` (PostgreSQL-gated) |
| Refuses a key directory whose KEK is behind the database's KEK epoch. | `refuseBackupKEKBehindDatabase` in `server/admin/backup_dek_epoch_guard.go` | `server/admin/backup_kek_epoch_guard_test.go:TestBackup_RefusesStaleKEKKeyDir` |
| Refuses a database whose schema epoch is newer than the binary. No archive is left behind. | `server/admin/backup.go`; `INV-ADMIN-backup-refuses-newer-schema` | `server/admin/backup_schema_epoch_test.go:TestAdminBackup_DatabaseSchemaNewerThanBinary_RefusedNoArchive` |
| Refuses while legacy plaintext notification URLs are not migrated yet. | `refuseUnmigratedLegacyNotificationURLs` in `server/admin/backup_legacy_url_guard.go` | `server/admin/backup_inplace_legacy_url_test.go:TestAdminBackup_InPlaceUpgradeBeforeFirstStart_NeverDropsTheURL` |
| A broken or unverifiable audit chain at the source only warns by default, and the backup is taken. `--require-valid-chain` refuses any chain state other than VALID. | `checkBackupSourceChain` in `server/admin/backup.go` | `server/admin/backup_require_valid_chain_test.go:TestAdminBackup_BrokenChain_WarnsByDefault_RefusesWithRequireValidChain_SQLite` and its siblings in that file |

#### A3. What a restore may install

| Rule | Where | Pinned by |
|---|---|---|
| v1 archives, a relabelled v1 archive and any other format version are refused. There is no flag that restores an unsigned archive. | `runAdminRestoreV2` in `server/admin/restore.go`; `INV-ADMIN-restore-refuses-unsigned-archive` | `server/admin/restore_v1_refused_test.go:TestAdminRestore_RelabelledV1Archive_IsRefused`, `server/admin/backup_restore_integration_test.go:TestAdminRestore_FailsOnFormatVersionMismatch` |
| An archive with a schema epoch newer than the binary is refused (ADR-097). | `server/admin/restore.go` | case `preflight schema epoch` of `server/admin/restore_refusal_audit_test.go:TestAdminRestore_SQLite_Refused_WritesRefusalEvent` |
| The manifest and checkpoint keys are unwrapped from the archive's own key files with the passphrase. The manifest signature is then checked, and a bad signature or any changed byte is refused. | `unwrapManifestAndCheckpointKeys`, `VerifyManifestSignature` | `internal/backupfmt/manifest_sign_test.go:TestVerifyManifestSignature_ExhaustiveSingleByteTamper`, `internal/backupfmt/archive_bitflip_test.go:TestArchiveBitFlip`, `internal/backupfmt/reader_gzip_tamper_test.go:TestExtractArchive_RefusesGzipTamper`, `server/admin/restore_archive_regions_test.go:TestAdminRestore_RefusesTamperInEveryArchiveRegion`, case `signature` of `server/admin/restore_refusal_audit_test.go:TestAdminRestore_SQLite_Refused_WritesRefusalEvent` |
| Rollback protection: the archive is compared with the audit high-water witness in `<data-dir>/.audit-highwater-witness`, and with the newest anchor in each `--anchor-dir`. An older archive is refused unless `--allow-rollback` is given, which writes an audit event. A fresh host with no witness proceeds. | `checkRollbackProtection`, `checkRollbackProtectionAnchored` in `server/admin/restore.go` | `server/admin/backup_restore_rollback_test.go:TestAdminRestore_RefusesRollback_WithoutOverride`, `server/admin/backup_restore_rollback_test.go:TestAdminRestore_AllowsRollback_WithOverride`, `server/admin/backup_restore_rollback_test.go:TestAdminRestore_FreshHost_NoWitness_Proceeds`, `server/admin/restore_anchor_dir_test.go:TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused`, `server/admin/restore_anchor_dir_test.go:TestAdminRestore_AnchorDir_FailClosedCases`, `server/admin/restore_rollback_witness_test.go:TestAdminRestore_AllowRollbackResetsWitnessToArchive` |
| The witness is compared and written under the seal list the archive's signature was made under: a pre-seal archive is refused on a sealed host, a post-seal archive restores. | `INV-ADMIN-restore-archive-mark-keeps-seal-binding` | `server/admin/restore_seal_manifest_test.go:TestAdminRestore_SealedHost_PreSealBackupRefused`, `server/admin/restore_seal_manifest_test.go:TestAdminRestore_SealedHost_PostSealBackupRestores`, `server/admin/restore_seal_manifest_test.go:TestAdminRestore_PostSealBackup_WritesSealedWitness` |
| A non-empty target is refused unless `--overwrite-existing` is given. A target that holds data also needs `--replace-existing-data`, and that flag alone is refused. | `refusePopulatedRestoreTarget` in `server/admin/restore_populated_guard.go` | `server/admin/restore_populated_refusal_test.go:TestAdminRestore_SQLite_OverwriteExisting_PopulatedTarget_RefusedKeysByteIdentical`, `server/admin/restore_replace_existing_data_test.go:TestAdminRestore_ReplaceExistingData_WithoutOverwriteIsRefused`, `server/admin/restore_replace_existing_data_test.go:TestAdminRestore_SQLite_ReplaceExistingData_ReplacesPopulatedTarget` |
| A target or an archive that records a newer DEK rotation protocol than the binary is refused. | `server/admin/restore_rotation_protocol_guard.go` | `server/admin/restore_rotation_protocol_refusal_test.go:TestAdminRestore_SQLite_TargetRecordsNewerRotationProtocol_Refused`, `server/admin/restore_archive_rotation_protocol_test.go:TestAdminRestore_SQLite_ArchiveRecordsNewerRotationProtocol_Refused` |
| Key files and data are installed together or not at all: staged files, a journal `.keyorix-restore-journal.json`, and `--recover` to finish or roll back an interrupted restore. | `server/admin/restore.go` | `server/admin/restore_overwrite_atomicity_test.go:TestAdminRestore_Overwrite_FailingLoad_LeavesPreRestoreStateIntact`, `server/admin/restore_overwrite_atomicity_test.go:TestAdminRestore_Overwrite_KillPoints` |
| A replaced file is renamed to `<path>.pre-restore-<timestamp>`, never truncated. Restored files are written 0600. | `writeRestoredFile`, `commitRestoredFile` | `server/admin/backup_restore_test.go:TestWriteRestoredFile_OverwriteExisting_MovesAsideNotTruncates`, `server/admin/backup_restore_test.go:TestWriteRestoredFile_AlwaysWrites0600` |
| The key-set manifest (ADR-138) is staged together with the restored key files. | `prepareRestoredKeySet` | `server/admin/restore_keyset_manifest_test.go:TestPrepareRestoredKeySet_StagesTheManifestWithTheKeyFiles` |
| Audit ids continue above any id already used on this host, as far as a signed anchor shows. | `restoredAuditIDFloor` in `server/admin/restore_audit_id_floor.go` | `server/admin/restore_same_host_audit_id_floor_test.go:TestAdminRestore_FreshestBackupSameHost_NoAuditIDReused_SQLite`, `server/admin/restore_audit_id_floor_anchor_test.go:TestRestoredAuditIDFloor_OnlyASignedAnchorMovesTheID` |
| Older archives get their data brought forward: notification URLs are encrypted, and the OTP expiry is backfilled. | `encryptRestoredNotificationURLs`, `backfillOTPExpiryForOlderArchive` | `server/admin/restore_otp_expiry_test.go:TestRestore_OlderArchiveGetsTheLegacyOTPExpiryBackfill`. No restore test found for the URL step. |
| Loaded data with a dangling secret reference is refused. This check has no override. | `runAdminRestoreV2` in `server/admin/restore.go` | `server/admin/backup_restore_secret_refs_test.go:TestAdminBackupRestore_RefusesDanglingSecretReference` |
| A refused restore appends `admin.restore_refused`, with its class, to the target's audit chain when the target has one. | `INV-ADMIN-restore-refusal-recorded` | `server/admin/restore_refusal_audit_test.go:TestAdminRestore_SQLite_Refused_WritesRefusalEvent`, `server/admin/restore_refusal_audit_test.go:TestAdminRestore_Postgres_Refused_WritesRefusalEvent` (PostgreSQL-gated) |
| Restore verifies the archive's audit chain inside the load transaction, after the rows are loaded and before anything is committed or installed, under the checkpoint key unwrapped from the archive's own key files. It refuses BROKEN (nothing installed, the live database and key files left in place, refusal class `audit-chain`). VALID, REPAIRED, SEALED, RESTARTED and INDETERMINATE are printed and restored; an archive with no signed checkpoint at all reads INDETERMINATE and stays a printed verdict. | `verifyAndEndCredentialsInLoad`, `verifyArchiveChainBeforeInstall` in `server/admin/restore_verify_before_install.go`; `INV-ADMIN-restore-verify-fails-only-on-broken` | `server/admin/restore_verify_verdict_table_test.go:TestAdminRestore_PreInstallVerifyRefusesOnlyBroken` (SQLite and PostgreSQL), `server/admin/restore_broken_verdict_test.go:TestAdminRestore_BrokenArchiveRefusedBeforeInstall`, `server/admin/restore_broken_chain_keeps_previous_db_test.go:TestAdminRestore_BrokenChainRefusedBeforeInstall_KeepsLiveDB_SQLite` |
| A check without the checkpoint key is refused unless `--forensic-keyless-verify` is given. The flag means only that the checkpoint key could not be derived. It is recorded as `admin.restore_forensic_keyless_verify`, like `--allow-rollback`, and a BROKEN chain is still refused. `--recover` of a journal an older binary wrote verifies after install, with the same rule for the key. | `restoreForensicKeylessVerify` in `server/admin/restore_verify_before_install.go`; the `--recover` path in `server/admin/restore.go` | subtests `keyless refused without the flag`, `keyless with --forensic-keyless-verify passes a clean chain` and `keyless with --forensic-keyless-verify still refuses BROKEN` of `server/admin/restore_verify_verdict_table_test.go:TestAdminRestore_PreInstallVerifyRefusesOnlyBroken` |
| By default restore ends, in the load transaction after the verification and before the commit, every credential the archive carried: sessions, WebAuthn ceremonies, MFA challenges, step-up tokens and grants, SSO login states and password-reset rows are deleted; personal access tokens and machine credentials are marked revoked; unused MFA recovery codes are marked used; active setup links are marked expired. The `admin.restore_completed` text says so. Dynamic-secret leases are not touched. `--keep-credentials` skips the step and records `admin.restore_credentials_kept`. | `endRestoredCredentials` in `server/admin/restore_end_credentials.go`; `INV-ADMIN-restore-ends-archived-credentials` | `server/admin/restore_end_credentials_test.go:TestAdminRestore_EndsRestoredCredentials_SQLite`, `server/admin/restore_end_credentials_test.go:TestAdminRestore_EndsRestoredCredentials_Postgres` (PostgreSQL-gated; both assert that a lease is untouched) |

### Decided, not built yet

None.

## Rejected alternatives

- A physical copy (the v1 `VACUUM INTO` file), and a `--format=physical` option kept beside v2: rejected in `docs/design-b3-backup-v2.md` §3.1 and §3.6. A physical copy works for one backend only, and two writers would have to be maintained.
- Note: that design note planned to keep a v1 reader in restore until 1.0. The code on main refuses v1 archives (A3, first row).
- Other alternatives (an unsigned manifest, writing over files in place): no source records them as rejected, so the reason is not recorded.

## Consequences

- An archive is as sensitive as the key directory plus the passphrase. It has no encryption of its own, so who may read it is decided by where it is stored.
- By default a backup succeeds on a broken chain and warns. Operators who want a hard stop pass `--require-valid-chain`.
- A restore can bring back older state only with `--allow-rollback`, and that is audited.
- By default no session, token or one-time code in the archive is valid after restore; every user signs in again and every PAT and machine credential is issued again. `--keep-credentials` brings them back, including any revoked or used after the backup, and is audited.
- Dynamic-secret leases come back with the data and end on their own expiry.
- A BROKEN archive is never installed. A restore without the checkpoint key happens only with `--forensic-keyless-verify`, and is audited.

## Open decisions

Not decided by this ADR. Each needs Andrei's decision.

> 2026-12-28: decisions 1 and 2 taken as (b): restore verifies the archive's chain before install and refuses BROKEN, and ends the archive's credentials unless `--keep-credentials` (see [restore-failure-modes.md](operator/restore-failure-modes.md)).

1. **Order of install and audit verification.** Decided 2026-12-25 (AUDIT D3): verify before install and refuse BROKEN. The keyless case was decided as FABLE-INFOSEC-ASBUILT-1 decision 2 (a): the flag is `--forensic-keyless-verify`, it covers only a checkpoint key that cannot be derived, and it is audited like `--allow-rollback`; an archive with no signed checkpoint stays a printed verdict. Built: A3.
2. **Credential state carried by an archive.** Decided 2026-12-25 (REDTEAM D-2, DATA F4, FABLE-INFOSEC-ASBUILT-1 decision 3 (b)): restore ends sessions, personal access tokens, machine credentials and one-time codes (recovery codes, reset codes, setup links) by default, `--keep-credentials` opts out, and leases are not touched. Built: A3.
3. **Default for a broken source chain at backup.**
   - Options: (a) warn (today); (b) refuse unless an explicit override is given.
   - Recommendation: (a), plus a separate decision on whether a pilot profile turns `--require-valid-chain` on.
4. **Encryption of the archive itself.**
   - Options: (a) none (today); (b) encrypt under a KEK-derived key; (c) leave it to the operator's storage.
   - Recommendation: (c), and document it in the operator runbook.
