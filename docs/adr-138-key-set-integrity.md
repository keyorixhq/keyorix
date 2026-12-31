# ADR-138: Key-set integrity and KEK rotation (as built)

**Status:** Proposed. Part A describes the code on main as built. Nothing is decided and not built yet. The open points are listed under "Open decisions" and are not decided here.
**Date:** 2026-12-24
**Related:** ADR-136 (backup and restore), ADR-144 (key envelope: KEK, DEK wrap, nil AAD with the DEK epoch as its control), `docs/operator/key-rotation-runbook.md`, `docs/multi-replica-keys.md`, `docs/design-audit-key-transition.md`, `internal/encryption/INVARIANTS.md`, `internal/keyfiles`.

## Context

Keyorix keeps one DEK (data encryption key) in a key directory, wrapped under a KEK (key encryption key) derived from the master passphrase or supplied by another key provider. Several mechanisms keep the key directory and the database in step: a KEK epoch and a DEK epoch in `system_metadata`, a DEK rotation protocol number, and a key-set manifest next to the key files. `admin encryption rotate-kek` changes the KEK. No ADR records these mechanisms or what rotate-kek does and does not achieve. This ADR writes down the code on main and names the test that pins each rule.

"No test found" means no test pins that rule today. "PostgreSQL-gated" means the test runs only with `KEYORIX_TEST_PG_DSN`.

## Decision

### Part A: as built

#### A1. KEK epoch (`kek.epoch`)

| Rule | Where | Pinned by |
|---|---|---|
| The KEK epoch is `kep-` followed by 16 HKDF bytes in hex, derived from the KEK with info `keyorix-kek-epoch-v1`. It identifies the KEK without revealing it. It is stored as `system_metadata["kek.epoch"]`. | `deriveKEKEpoch` in `internal/encryption/kek_epoch.go` | `internal/encryption/kek_epoch_test.go:TestKEKEpoch_DerivationFollowsTheKEK` |
| At start, a database with no epoch is seeded with the current one. A database with another KEK's epoch is refused (`ErrKEKEpochMismatch`). An unreadable value fails closed. | `verifyOrSeedKEKEpoch`, called from `StartDEKEpochGuard` | `internal/encryption/kek_epoch_test.go:TestKEKEpoch_DatabaseWithoutEpochSeedsAndStarts`, `internal/encryption/kek_epoch_test.go:TestKEKEpoch_OtherKEKRefusedAtStart`, `internal/encryption/kek_epoch_unreadable_db_test.go:TestKEKEpoch_UnreadableDatabaseFailsClosed` |
| A KEK change (rotate-kek, migrate-provider) records the next epoch in `kek.epoch.next` before the key files change, then swaps it in after they commit. A start with the new KEK completes an interrupted swap. | `PrepareKEKEpochChange`, `CommitKEKEpochChange` | `internal/encryption/kek_epoch_test.go:TestKEKEpoch_ChangeSteps`, `internal/encryption/kek_epoch_test.go:TestKEKEpoch_InterruptedChangeCompletedByNewKEK` |
| Key writers and `admin backup` refuse a key directory whose KEK is not the database's KEK. | `CheckKEKEpoch` | `internal/encryptionops/kek_epoch_writers_test.go:TestKEKEpoch_KeyWritersRefusedOnStaleKEKHost`, `server/admin/backup_kek_epoch_guard_test.go:TestBackup_RefusesStaleKEKKeyDir` |
| On PostgreSQL a running replica is fenced when another host changes the KEK. | KEK epoch watcher in `internal/encryption` | `internal/encryption/kek_epoch_postgres_test.go:TestKEKEpoch_Postgres_RunningReplicaFencedByKEKChangeElsewhere` (PostgreSQL-gated) |

#### A2. DEK epoch (`dek.epoch`)

| Rule | Where | Pinned by |
|---|---|---|
| The DEK epoch is an HMAC fingerprint of the DEK, or `rotating:<old fingerprint>` while a rotation's sweep is running. | `internal/encryption/dek_epoch.go` | `internal/encryption/dek_epoch_test.go:TestDEKEpoch_SQLiteBootSeedsAndRotationKeepsEpoch` |
| An absent epoch is seeded only after the DEK has decrypted an existing row. A wrong DEK is refused and seeds nothing. | `verifyDEKBeforeSeeding` | `internal/encryption/dek_epoch_seed_any_dek_test.go:TestDEKEpoch_SeedRefusesWrongDEKWithoutSecretVersions` |
| On PostgreSQL: a watcher, a fence on `Encrypt` (`ErrDEKWriteFenced`) and a compare-and-set rotation stop a replica writing under a DEK another host has retired. | `internal/encryption/dek_epoch.go` | `internal/encryption/dek_epoch_postgres_test.go:TestDEKEpoch_Postgres_RunningReplicaFencedByRotationElsewhere` (PostgreSQL-gated) |
| On SQLite the epoch is checked or seeded at boot only. There is no watcher, because only one process holds the database. | `INV-ENCRYPTION-sqlite-dek-epoch-at-boot` | `internal/encryption/dek_epoch_test.go:TestDEKEpoch_SQLiteBootSeedsAndRotationKeepsEpoch` |
| A pending DEK (`<dek_path>.pending`) written by a rotation is kept after the rotation's commit until it is promoted, and is removed only behind the redo marker that names it. | `internal/encryption/service_rotation.go`; `INV-ENCRYPTION-pending-dek-kept-after-commit`, `INV-ENCRYPTION-redo-marker-bound-to-its-pending-dek` | `internal/encryption/pending_dek_cleanup_guard_test.go:TestCleanPendingDEK_OnlyBehindTheRedoMarker`, `internal/encryptionops/review_coverage_test.go:TestKeyWriters_AfterInterruptedRotation_NewDEKSurvives` |

Start-up handling of a pending DEK is being changed by the open PR [#6038](https://github.com/keyorixhq/keyorix/pull/6038). This ADR describes main before that PR and will be amended when it merges.

#### A3. DEK rotation protocol (`dek.rotation_protocol`)

| Rule | Where | Pinned by |
|---|---|---|
| The database records the newest rotation protocol that any binary serving or rotating it implements. The current value is 5. History: 1 implicit (no DEK epoch), 2 DEK epoch fence and compare-and-set, 3 `tls_ca` swept, 4 `acme_cache` swept, 5 `api_clients` and `api_tokens` no longer swept (dropped by #2541). | `dekRotationProtocol` in `internal/encryption/rotation_protocol.go` | `internal/encryption/rotation_protocol_swept_tables_test.go:TestDEKRotationProtocol_SweptTablesPinned` |
| The value is only ever raised: at every server start (`StartDEKEpochGuard`) and in every rotation sweep. | `internal/encryption/rotation_protocol.go` | `internal/encryption/rotation_protocol_sqlite_start_test.go:TestStartDEKEpochGuard_SQLiteRecordsRotationProtocol` |
| A DEK rotation refuses a recorded value newer than its own, or an unreadable one, before it writes a key file or a row. `admin restore` refuses the same way (ADR-136). | `RotateDEKWithSweep`, `CheckRecordedRotationProtocol` | `internal/encryption/rotation_protocol_test.go:TestRotateDEKWithSweep_RefusesNewerRecordedRotationProtocol` |
| A binary built before the protocol value existed does not read it. | `internal/encryption/rotation_protocol.go` | No test found. |

#### A4. Key-set manifest (`keyset.manifest.json`)

| Rule | Where | Pinned by |
|---|---|---|
| The manifest records a generation number and one SHA-256 per key file. Every key-material writer stages the next generation before it changes an active file and commits it after. | `internal/keyfiles/manifest.go` | `internal/keyfiles/manifest_writers_structural_test.go:TestEveryKeyMaterialWriterUpdatesTheManifest` |
| At boot a set is classified from the recorded hashes. A complete set is accepted. A partial, mixed-generation or foreign set is refused. A crash at any point leaves a state boot can classify. | `ReconcileKeySet` in `internal/keyfiles/reconcile.go` | `internal/keyfiles/crash_reconcile_fuzz_test.go:FuzzKeySetCrashReconcile`, `internal/encryption/keyset_manifest_crash_test.go:TestRotateKEKCrashPoints_BootClassifiesAndRecovers`, `internal/keyfiles/manifest_adopt_test.go:TestVerify_PreManifestPartialSet_IsRefused`, `internal/keyfiles/manifest_adopt_test.go:TestReconcile_AfterAdoption_MixedSetIsRefused` |
| A complete set with no manifest, or with one that cannot be parsed, is adopted with a warning and the event `encryption.keyset_manifest_adopted`. An unparseable manifest is moved aside first. | `internal/keyfiles/reconcile.go` | `internal/keyfiles/manifest_adopt_test.go:TestReconcile_PreManifestCompleteSet_IsAdoptedOnce`, `internal/keyfiles/manifest_adopt_test.go:TestReconcile_UnparseableManifest_IsMovedAsideAndAdopted`, `internal/keyfiles/manifest_adopt_test.go:TestReconcile_PreManifestSetOnReadOnlyKeyDir_WarnsAndBoots` |
| **The manifest is not authenticated.** Its hashes are unkeyed. It detects accidents (a torn write, a half-copied or mixed set). It does not detect a deliberate change by someone who can write the key directory, since they can rewrite the manifest too. | package comment in `internal/keyfiles/manifest.go` | Not testable as a property. No test found. |

#### A5. `rotate-kek`

| Rule | Where | Pinned by |
|---|---|---|
| rotate-kek derives a new KEK from a new passphrase and a fresh salt, and re-wraps the **same** DEK under it. No database row is re-encrypted. It works only with the password key provider; other providers use `migrate-provider`. | `internal/encryptionops/kek.go`; `server/admin/encryption.go` | `internal/encryptionops/kek_test.go:TestRotateKEKWithConfig_Success_NewPassphraseWorksOldDoesNot`, `internal/encryptionops/review_encryptionops_kek_test.go:TestRotateKEKWithConfig_NonPasswordProviderRefusedUpFront` |
| After it succeeds, the old passphrase no longer opens the current key directory, and the DEK value is unchanged. | `internal/encryptionops/kek.go` | `internal/encryptionops/kek_test.go:TestRotateKEKWithConfig_Success_NewPassphraseWorksOldDoesNot` |
| **rotate-kek does not revoke.** Any earlier copy of the wrapped DEK (a backup archive, an old copy of the key directory, a `<dek_path>.migrate-backup.*` file) still unwraps the same DEK with the old passphrase. rotate-kek names leftover migrate-backup files and points to `migrate-provider cleanup --confirm`. Retiring the DEK itself takes a DEK rotation. | `warnLeftoverMigrateBackups` in `internal/encryptionops/kek.go` | `internal/encryptionops/review_encryptionops_kek_test.go:TestRotateKEKWithConfig_NamesLeftoverMigrateBackups` |
| Write order: `kek.salt.pending`, then `<dek_path>.pending`, stage the manifest, rename the DEK, rename the salt, commit the manifest. The KEK epoch and the KEK-derived audit checkpoint key move with it. A crash between the two renames is finished at boot from the manifest. | `commitNewKEKFiles` in `internal/encryption/keymanager_kek_rotation.go`; `rotateKEK` in `internal/encryptionops/kek.go` | `internal/encryption/keyset_manifest_crash_test.go:TestRotateKEKCrashPoints_BootClassifiesAndRecovers` |
| A leftover `kek.salt.pending` from a rotate-kek that stopped before it changed the active keys is kept at start with a warning. `admin backup` refuses while it exists. `admin encryption clear-stale-salt-pending` removes it only when every check passes. | `server/admin/encryption_clear_stale_salt.go` | `server/admin/backup_stale_salt_pending_test.go:TestAdminBackup_StaleSaltPendingAfterBoot_RefusedVisiblyUntilRemoved`, `server/admin/backup_stale_salt_pending_boot_log_test.go:TestBootLeavesStaleSaltPending_WarnsThatBackupsRefuseUntilMoved` |
| rotate-kek refuses while a server holds the exclusive lock. | `internal/encryptionops/kek.go` | `internal/encryptionops/kek_test.go:TestRotateKEKWithConfig_RefusesWhileServerHoldsExclusiveLock` |

### Decided, not built yet

None.

## Rejected alternatives

- Re-encrypting every row on a passphrase change: rotate-kek re-wraps only the DEK. A DEK rotation is the separate operation that re-encrypts rows (comment at the top of `internal/encryptionops/kek.go`).
- Letting an older admin binary rotate a database a newer server serves: rejected by the rotation protocol number. An older binary got a rotation wrong without knowing it (comment in `internal/encryption/rotation_protocol.go`).
- A keyed (authenticated) manifest: not built. No source records a reason.

## Consequences

- rotate-kek protects only the current key directory after a passphrase leak. Earlier copies still unwrap the DEK with the old passphrase. A DEK rotation retires that DEK for the live database, but earlier copies still open the data they contain.
- The manifest protects against operator and crash accidents, not against a writer of the key directory.
- Multi-replica fencing (KEK and DEK watchers) exists on PostgreSQL only. SQLite relies on the single-process lock and the boot check.

## Open decisions

Not decided by this ADR. Each needs Andrei's decision.

1. **Authenticating the key-set manifest.**
   - Options: (a) keep it unkeyed (today); (b) key it under a KEK-derived key; (c) bind the manifest generation to a value in the database.
   - Recommendation: (c). A key-directory writer cannot forge it, and it needs no new key.
2. **What a passphrase change should promise.**
   - Options: (a) rotate-kek stays a re-wrap and the runbook says it does not revoke; (b) add a combined "rotate-kek, then rotate the DEK" path for a leaked passphrase.
   - Recommendation: (b) as an operator flow on top of the two existing commands, with (a)'s wording in the runbook.
3. **Start-up handling of a pending DEK.** Being changed by [#6038](https://github.com/keyorixhq/keyorix/pull/6038).
   - Options: decide after that PR lands.
   - Recommendation: amend this ADR when #6038 merges.
4. **Fencing on SQLite.**
   - Options: (a) boot check only (today); (b) add a runtime check.
   - Recommendation: (a). One process holds a SQLite database.
