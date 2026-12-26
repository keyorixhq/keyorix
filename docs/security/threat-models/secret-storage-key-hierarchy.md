# Threat Model: Secret Storage and Key Hierarchy

> Part of [`docs/security/threat-models/`](README.md). Derived from
> [`../architecture.md`](../architecture.md) §1-2 and
> [`../threat-model.md`](../threat-model.md) §2 (Assets) and §5.1
> (insider threat / host-root). This is the component most buyers and
> auditors scrutinize first — where the product's core confidentiality
> promise either holds or doesn't.

## 1. System context

Envelope encryption: every secret value is AES-256-GCM encrypted under a
per-install Data Encryption Key (DEK); the DEK is wrapped by a Key
Encryption Key (KEK) that can come from eight different sources. The
single most important fact to model here: **where the KEK lives
determines what host root can and cannot do.**

```mermaid
flowchart TB
    subgraph Client-facing
        REQ[Secret read/write\n(via core.Authorize)]
    end

    subgraph KeyHierarchy["Key hierarchy"]
        KEKSRC{{"KEK source\n(key_provider.type)"}}
        PW[password: PBKDF2-SHA256\n600k iterations]
        FILE[file: raw key material]
        ENVK[env: var value]
        EXEC[exec: operator command stdout]
        SHAMIR["shamir: K-of-N reconstruction\n+ HMAC commitment"]
        TPM[tpm: sealed to host TPM 2.0]
        KMS[aws/gcp/azure-kms:\nenvelope-wrapped by cloud KMS/HSM]
        KEK[("KEK\n(never persisted)")]
        DEK[("DEK\n(wrapped by KEK, on disk)")]
    end

    CIPHER[("secret ciphertext\nAES-256-GCM, AAD-bound\nto secretID:projectID:version")]

    REQ --> KEKSRC
    KEKSRC --> PW & FILE & ENVK & EXEC & SHAMIR & TPM & KMS
    PW & FILE & ENVK & EXEC & SHAMIR & TPM & KMS --> KEK
    KEK -->|unwraps| DEK
    DEK -->|encrypts/decrypts| CIPHER
```

## 2. Trust boundaries

| Actor | Local file-KEK install | KMS/HSM/TPM-backed install |
|---|---|---|
| Host root | **Has everything** — ciphertext, wrapped DEK, and KEK-derivation material are all local. No application-layer control changes this. | KMS/HSM: a copy of the disk cannot unwrap without the external boundary, but code on the host with the host's cloud credentials can ask the KMS to unwrap. TPM: the seal binds the KEK to one chip, not to a boot state, so code running on that machine can ask the TPM for the key ([`tpm-sealed-kek.md`](tpm-sealed-kek.md)) |
| DB-only actor (no host access) | Has ciphertext and the wrapped DEK, not the KEK-derivation material (e.g. the master passphrase) — cannot decrypt alone | Same |
| Network attacker (no credentials, no host access) | Cannot reach key material at all — there is no network path to the KEK | Same |

This is stated plainly rather than implied, per
`docs/design-b2-recover-admin.md` §1: *"this recovery key does not
protect your secrets from root — it protects your admin account from
anyone who is not you."*

## 3. Threat table

| ID | STRIDE | Description | Mitigation | Evidence link | Residual risk / GAP |
|---|---|---|---|---|---|
| KEY-1 | Tampering | A ciphertext from one secret/project/version is transplanted onto another, passing decryption as if it were the original. | AAD binds each ciphertext to `secretID:projectID:version` — a ciphertext cannot be transplanted. | `../architecture.md` §1 | None identified. |
| KEY-2 | Information disclosure | A transient KMS/TPM outage silently falls back to a weaker, software-derivable key source, downgrading the deployment's real security floor. | A `Fallbacks` chain to a weaker provider requires explicit `AllowWeakerFallback: true`; without it, `crypto.DetectFallbackDowngrade` makes such a chain a hard startup error. | `../architecture.md` §1 | None identified. |
| KEY-3 | Tampering | A threshold-1 attacker forges one additional Shamir share to reach the reconstruction threshold. | HMAC-SHA256 commitment (`shamir_commitment`) verified against the reconstructed secret. | `internal/crypto`, `#429` | None identified. **Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-2, EVIDENCE-1 F-4):** "None identified" omits a residual. The commitment is optional. Without a configured `shamir_commitment` a holder of threshold-1 genuine shares can forge one more share that sets the KEK, because Shamir interpolation is linear (`internal/encryption/INVARIANTS.d/INV-ENCRYPTION-shamir-commitment-binds-new-kek.md`). The config has `storage.encryption.key_provider.insecure_omit_shamir_commitment_check` (`internal/config/insecure_settings_registry.go:394`; a blank `shamir_commitment` counts as omitted), and an install whose split predates #429 "still unseals without a commitment (warned at every start, by design)" (same invariant file, "Not covered"). New `migrate-provider --to-type shamir` refuses without `--to-shamir-commitment`; the protection holds only for installs that configure the commitment. |
| KEY-4 | Information disclosure | A wrapped-DEK blob is not bound to a specific install under a KMS mode that doesn't support a binding context (Azure's RSA wrap), allowing cross-install blob reuse. | Attempting `kms_encryption_context` against Azure is a hard startup error, not a silent downgrade — the primitive's own limitation is surfaced loudly. | `../architecture.md` §1 | None identified for Keyorix's handling; the underlying Azure primitive limitation itself is out of Keyorix's control. |
| KEY-5 | Information disclosure | Key material (secret values, key bytes, passphrases, raw tokens) is written to a log sink. | Audited across every sink — none of the above is ever logged. | [`../SECURE-CODING.md`](../SECURE-CODING.md) §5 | None identified. |
| KEY-6 | Information disclosure | A key-rotation sweep silently skips rows (unordered pagination) or omits a newly-added encrypted field, leaving some secrets under the old key while reporting rotation complete. | Sweep ordered by primary key; sweep *completeness* enforced by a structural AST-parsing guard, not a hand-maintained list. | `internal/encryption/sweep_completeness_test.go`; `TestSweep_PaginatesByPrimaryKey` (`internal/encryption/sweep_pk_pagination_test.go`); ADR-010 | None identified. **What `TestSweep_PaginatesByPrimaryKey` verifies (#6059, EVIDENCE-TESTS-1 F-8; the "ordered by primary key" half of this row):** with the batch size set to 2 and seven `secret_versions` rows inserted out of key order, `sweepSecretVersions` visits every row exactly once, in ascending `id` order, each batch starting after the previous batch's last key; the same is asserted for the verify-pass keyset reader `readSweptSecretVersions`. Red proof (throwaway export): dropping `Order("id")` from the sweep fails on PostgreSQL with rows visited twice and skipped (`visited [105 102 106 103 102 106 106]`); dropping it from the reader fails on PostgreSQL; `Order("id DESC")` fails on both engines. **What it does not cover:** a dropped `ORDER BY` is caught only by the PostgreSQL run (`KEYORIX_TEST_PG_DSN` set); on SQLite the table is stored in key order, so that mutation passes there and only a reversed or wrong order fails; without the DSN the PostgreSQL half is skipped with a "NOT run" reason. It covers the `secret_versions` sweep and its reader, not any other table the rotation touches, and not rows written while a sweep is running. It says nothing about the other half of this row (a newly added encrypted field being omitted), which rests on `sweep_completeness_test.go`. |
| KEY-7 | Information disclosure | Key-derived material (KEK, evidence-signing key, audit-checkpoint key) survives in process memory after it's no longer needed, recoverable by a later memory capture. | Wiped on graceful shutdown and DEK rotation via a real byte-by-byte overwrite, confirmed at the compiler level (`runtime.memclrNoHeapPointers`, not eliminated as dead code). | `security-review-2026-09.md` "Memory zeroization" | **Open, stated honestly.** `KEYORIX_MASTER_PASSWORD` itself cannot be wiped (string-shaped from `os.Getenv`, and Go strings can't be zeroed once created). The *sourcing* half is fixed (ADR-099 gives a wipeable `[]byte` alternative); the env var remains the documented weakest, last-resort fallback. |
| KEY-8 | Information disclosure | Secret-value plaintext accumulates unwiped heap copies between decryption and the wire. | None — structural to Go strings' immutability and `encoding/json`'s API, not a missed call site. | `../threat-model.md` §6 | **Open design gap, not a code defect.** At least three unwiped copies per read (the `gcm.Open` output, a `string()` conversion, a JSON/protobuf buffer). Closing it would mean threading `[]byte`-only plaintext through the entire read path — not attempted. |

### Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1)

Four statements above are corrected against the code on `origin/main`; the original text is kept.

- **"Eight different sources" (section 1):** the diagram lists nine: `password`, `file`, `env`, `exec`, `shamir`, `tpm`, `aws-kms`, `gcp-kms`, `azure-kms` (`providerTiers`, `internal/crypto/provider_tier.go`).
- **"KEK (never persisted)" (diagram):** the plaintext KEK is never written to disk. Material from which it is recovered is: the salt `kek.salt` for `password`, the TPM-sealed blob for `tpm`, and the KMS-wrapped KEK blob for the three `*-kms` providers.
- **KEY-4:** the blob that is not install-bound under Azure is the **wrapped KEK** blob (KMS wraps the KEK, ADR-041), not the wrapped DEK. The wrapped DEK is wrapped under the KEK with no AAD (ADR-077 correction of the same date).
- **KEY-7:** "wiped on graceful shutdown and DEK rotation" is true of the keys derived from the KEK (evidence-signing, audit-checkpoint, backup-manifest; `KeyManager.Wipe`, `internal/encryption/keymanager_io.go`) and of the superseded DEK. The KEK slice itself is wiped when the DEK has been unwrapped, not at shutdown. The three derived keys and the DEK stay in memory for the process lifetime, and with the `password` provider the passphrase string does too (ADR-099), so the KEK can be re-derived at any time during that lifetime. KEY-7 therefore covers "no stale copy after replacement", not "the key capability is absent from memory".

## 4. Residual risks, stated honestly

Both items above marked "not fixed" are carried forward here rather than
re-litigated, matching `../threat-model.md` §6's own framing: the
transient in-process exposure and the `KEYORIX_MASTER_PASSWORD` wipe gap
are structural, acknowledged, and not claimed as closed.
