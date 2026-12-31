# ADR-144: Key envelope, KEK and DEK (as built)

**Status:** Proposed. Part A describes the code on main as built. Part B records a decision taken on 2026-12-25 (Andrei, FABLE-INFOSEC-ASBUILT-1 decisions 1 (a) and 4 (a)). Nothing is decided and not built yet.
**Date:** 2026-12-31
**Related:** ADR-004 (envelope encryption; its only text is a paragraph in the private design bible, which this ADR replaces as the reference), ADR-077 (cipher choice), ADR-099 (passphrase sources), ADR-136 (backup and restore), ADR-138 (key-set integrity and KEK rotation), `internal/encryption/INVARIANTS.md`.

## Context

Secret values and TOTP secrets are encrypted at rest under one data encryption key (DEK) per install. The DEK is stored on disk only wrapped under a key encryption key (KEK). ADR-004 was never a file. Its one paragraph was written for the passphrase provider, and three of its sentences no longer match the code: the passphrase variable is one source of four, not a requirement; the KEK is wiped when key-manager initialisation returns, not right after the DEK unwrap; and "never on disk" holds for the passphrase provider only. This ADR records the code on main and names the test that pins each rule. Key-set epochs, the key-set manifest and `rotate-kek` are in ADR-138 and are not repeated here.

"No test found" means no test pins that rule today.

## Decision

### Part A: as built

#### A1. KEK

| Rule | Where | Pinned by |
|---|---|---|
| With the `password` key provider the KEK is PBKDF2-HMAC-SHA256 with 600000 iterations, over the passphrase and a 32-byte random salt stored in `kek.salt` (0600). An empty passphrase is refused. A salt of any other length is refused. | `PBKDF2Iterations` and `saltSize` in `internal/crypto/password_provider.go` | `internal/encryption/encryption_test.go:TestGenerateKEK_DefaultIterationsMeetsOWASPMinimum`, `internal/crypto/keyprovider_test.go:TestPasswordKeyProvider_DeterministicAndMatchesLegacyKDF`, `internal/crypto/keyprovider_test.go:TestPasswordKeyProvider_EmptyPassphraseRejected`, `internal/encryption/encryption_s25_test.go:TestKeyManager_DeriveKEK_EmptyPassphrase_Error`, `internal/encryption/encryption_s2_test.go:TestKeyManager_Initialize_InvalidSaltSize` |
| The passphrase comes from a file descriptor, a file, standard input or `KEYORIX_MASTER_PASSWORD` (ADR-099). The variable is one source, not a requirement. Other key providers need no passphrase. | ADR-099 | No test named here. |
| A KEK shorter than 32 bytes from any provider is refused. | `Initialize` in `internal/encryption/keymanager_lifecycle.go` | `internal/encryption/kek_min_len_test.go:TestInitialize_ShortKEKProvider_FailsClosed` |

#### A2. DEK wrap

| Rule | Where | Pinned by |
|---|---|---|
| The DEK is 32 random bytes, wrapped with AES-256-GCM under the KEK. The stored blob is `nonce (12) \|\| ciphertext (32) \|\| tag (16)`, 60 bytes, in `dek.key` (0600). The nonce is drawn by `cipher.NewGCMWithRandomNonce`. | `wrapKey`, `unwrapKey` in `internal/encryption/keymanager_lifecycle.go` | `internal/encryption/encryption_s23_test.go:TestWrapKey_ThenUnwrapKey_RoundTrip`, `internal/encryption/key_commitment_fuzz_test.go:TestKeyCommitment_NoKeyIDOrVersionBinding` (the blob is exactly nonce, DEK and tag) |
| The wrap carries no additional authenticated data (AAD) and no key identifier: `Seal` and `Open` are called with a nil AAD. The blob does not name its role, its file, its generation or its KEK, so at the key-manager layer any 32-byte key wrapped under the same KEK loads as the DEK. This is accepted on purpose (B1). | `wrapKey`, `unwrapKey` in `internal/encryption/keymanager_lifecycle.go` | `internal/encryption/key_commitment_fuzz_test.go:TestKeyCommitment_NoKeyIDOrVersionBinding` |
| The control above the wrap is the DEK epoch (ADR-138 A2): a `dek.key` that is not the database's DEK is refused at start with `ErrDEKEpochMismatch`, even though the key manager loaded it. | `StartDEKEpochGuard`; `ErrDEKEpochMismatch` in `internal/encryption/dek_epoch.go` | `internal/encryption/key_commitment_epoch_db_test.go:TestKeyCommitment_EpochGuard_SQLite`, `internal/encryption/key_commitment_epoch_db_test.go:TestKeyCommitment_EpochGuard_Postgres` (PostgreSQL-gated), `internal/encryption/key_commitment_epoch_db_test.go:TestKeyCommitment_EpochGuard_RedProof` |
| AES-GCM is not key-committing, and a row's stored `key_version` is outside the authenticated data. Both are pinned as known gaps by tests that fail if the gap closes. | `internal/encryption` | `internal/encryption/key_commitment_fuzz_test.go:TestKeyCommitment_PartitionedCiphertext_DocumentedGap`, `internal/encryption/key_commitment_fuzz_test.go:TestKeyCommitment_NoKeyIDOrVersionBinding` |

#### A3. What is on disk and in memory

| Rule | Where | Pinned by |
|---|---|---|
| With the `password` provider only the salt and the wrapped DEK are on disk. The KEK and the unwrapped DEK are never written. With the `file` provider the raw KEK material is a file by design; with KMS or TPM a wrapped or sealed KEK blob is. | `internal/encryption/keymanager_lifecycle.go`; `internal/crypto` providers | `internal/encryption/atrest_memory_canary_selftest_test.go:TestAtRestOracle_CleanLifecycleHasNoFindings`, `internal/encryption/atrest_memory_canary_selftest_test.go:TestAtRestOracle_DetectsPlantedDEKOnDisk` (password provider). No test found for the other providers' on-disk material. |
| The KEK slice is wiped when key-manager initialisation returns, after the DEK is unwrapped and three keys are derived from it. The DEK and the three derived keys stay in memory for the life of the process and are wiped on shutdown. The passphrase is a Go string and cannot be wiped. | `Initialize` (`defer wipeBytes(kek)`) in `internal/encryption/keymanager_lifecycle.go` | `internal/encryption/wipebytes_sweep_test.go:TestWipeBytesSweep_EveryKeyLocalIsWipedOnEveryReturn`, `internal/encryption/g62_dek_safety_test.go:TestServiceShutdown_WipesEncryptionServiceDEK`, `internal/encryption/backup_manifest_key_test.go:TestBackupManifestKey_WipedOnShutdown` |
| The three derived keys (evidence signing, audit checkpoint, backup manifest) come from the KEK, not the DEK, each under its own label. A DEK rotation does not change them; a KEK change does. | `deriveEvidenceSignKey`, `deriveAuditCheckpointKey` in `internal/encryption/keymanager_lifecycle.go`; `internal/auditverify/backup_manifest_key.go` | `internal/encryption/backup_manifest_key_test.go:TestBackupManifestKey_StableAcrossDEKRotation`, `internal/auditverify/backup_manifest_key_test.go:TestDeriveBackupManifestKey_DomainSeparatedFromAuditCheckpointKey`, `internal/auditverify/backup_manifest_key_test.go:TestDeriveBackupManifestKey_DiffersForDifferentKEKs` |

#### A4. Start-up

| Rule | Where | Pinned by |
|---|---|---|
| A missing `dek.key` beside existing key material is not replaced by a fresh DEK. A short write of a new wrapped DEK heals on the next start. Missing key material with encryption explicitly on refuses to start. | `ensureWrappedDEKExists` in `internal/encryption/keymanager_lifecycle.go`; startup validation | `internal/encryption/kek_no_mint_over_dek_test.go:TestKEKProviders_NeverMintOverAnExistingWrappedDEK`, `internal/encryption/keymanager_init_dek_torn_write_test.go:TestEnsureWrappedDEKExists_ShortWriteSelfHeals`, `server/adr112_startup_validation_keys_test.go:TestRunStartupValidation_ExplicitTrue_MissingKeyMaterial_RefusesToStart` |
| If encryption is enabled and the secret-value encryptor is not active after wiring, the server refuses to start. | `server/wire_encryption.go` | `server/verify_encryption_wiring_test.go:TestSecretValueEncryptedAtRest` covers the wired case only. No test found for the refusal. |

### Part B: decided 2026-12-25

#### B1. The DEK wrap keeps a nil AAD

Decision 1 (a) of FABLE-INFOSEC-ASBUILT-1. The wrap stays without AAD, on purpose. The control against a foreign or swapped `dek.key` is the DEK epoch check (ADR-138 A2, A2 above), not the wrap. A re-wrap migration only to add AAD buys little while that check exists.

The next time the wrapped-DEK format changes for another reason, that change also binds a fixed role label as AAD (for example `keyorix-dek-wrap-v2`), with a reader for the old form. Binding the key-set generation as well is not planned: it would couple every rotation writer to the wrap and repeats what ADR-138 open decision 1 would give.

Built: the nil AAD and the epoch check are the code on main (A2). Not built: the role label, which waits for a format change and has no session yet.

### Decided, not built yet

None. The role-label AAD in B1 is tied to a future format change, not scheduled work.

## Rejected alternatives

- A one-time re-wrap of every `dek.key` with a role label now (option (b) of decision 1 taken immediately): rejected on 2026-12-25 for the reason in B1.
- Binding the role and the key-set generation in the AAD (option (c)): rejected, see B1.
- Folding this text into ADR-138: rejected (decision 4 (a)). ADR-138 is about the key set and rotation; the envelope is referenced by ADR-077, ADR-099 and ADR-136 and needs its own target.

## Consequences

- Whoever holds the passphrase and a copy of `kek.salt` and `dek.key` (the key directory, or a backup archive) holds the DEK. A passphrase change (`rotate-kek`) re-wraps the same DEK and does not revoke older copies (ADR-138 A5).
- The wrap alone cannot tell the current DEK from another key wrapped under the same KEK. Detection of a swapped file rests on the DEK epoch in the database, and on the key-set manifest, which is unkeyed (ADR-138 A4).
- A process memory dump at any time after start contains the DEK and the three derived keys.
- Raising the PBKDF2 count changes the derived KEK and so needs a re-wrap migration. The count is a constant.

## Open decisions

None raised here. The key-set open decisions are in ADR-138.
