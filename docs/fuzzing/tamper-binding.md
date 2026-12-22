# Storage tamper and binding oracle

Test-only oracle in `internal/tamperbind`. It damages stored, protected data one
cell at a time, then drives the real read paths and checks one property:

> A read returns exactly the original plaintext or an error. It never returns
> other plaintext, never panics, and an audit verifier never reports VALID for a
> damaged audit row or checkpoint.

Only this sound direction is asserted. A damage that is harmless (decodes to the
identical row) is skipped and counted, not asserted on.

## Artefact table

"Bound to" is the context the artefact must not be usable outside of.
"On damage" is what a read must do, and which test proves it.

| Artefact | Stored in | Bound to | On damage a read must | Proven by |
|---|---|---|---|---|
| Secret value ciphertext | `secret_versions.encrypted_value` (JSON document: data + metadata incl. nonce, key version, aad version) | AES-GCM AAD `keyorix:v2:<secretID>:<projectID>:<versionNumber>`; the DEK of its key epoch | return an error (authentication failure) | `TestTamper_SecretVersions/secret_versions.encrypted_value` |
| Ciphertext of another row, other version, other secret, other project | same column, swapped in | the AAD above | error | same test, `swap-from-row-N` cases |
| Ciphertext sealed under another key (other epoch) with the row's own correct AAD | same column and `encryption_metadata` | the DEK | error | same tests, `swap-foreign-key-*` cases |
| Per-row encryption metadata | `secret_versions.encryption_metadata` | routes the read by the kind of envelope it holds, anything else = refuse | error unless it is a well-formed envelope | `.../encryption_metadata` (one gap, below) |
| AAD context columns | `secret_versions.version_number`, `secret_versions.secret_node_id`, `secret_nodes.project_id` | they ARE the AAD inputs | error; never other plaintext | `.../version_number`, `.../secret_node_id`, `.../project_id` (one gap, below) |
| Audit row | `audit_events` (hashed fields, `prev_hash`, `entry_hash`) | SHA-256 chain over the previous row's hash and the hashed fields | online and offline verifier both report not-VALID | `TestTamper_AuditRows` (15 columns) |
| Audit checkpoint | `audit_checkpoints` (`chained_events`, `head_id`, `head_hash`, `key_version`, `signature`) | HMAC under the KEK-derived checkpoint key | offline verifier with the key reports not-VALID | `TestTamper_AuditCheckpoints` (latest row; gap below) |
| Wrapped DEK, KEK material, salt | key files (`dek.key`, `kek.salt`) | KEK from the passphrase/provider | refuse to unwrap | NOT in this oracle, see "Not checked" |
| Backup member | gzip+tar archive: per-entry sha256 in a signed manifest | manifest HMAC | refuse extraction | NOT in this oracle, existing `TestArchiveBitFlip` |

## Damage set (per cell)

In place: single-bit flip at the first, last and middle byte (and the high bit
for blobs), truncate to len-1, len/2 and 0, extend by 1 and by 16 bytes; for an
integer cell: flip bit 0, flip bit 20, set 0, add 1. Swap: replace the cell with
every distinct value of the same column from another row. Foreign key: for the
two ciphertext columns, a value sealed under a different DEK with the row's own
AAD. The stored document has no length field: it is JSON, so the length cases
are covered by truncate and extend.

## Read paths run after every damage

`GetSecretValue` per secret (latest), `GetSecretValueByVersion` per version,
`GetSecretVersions` (history, must not panic), `ListSecrets` followed by a read
of every listed secret (the bulk-export shape), the online
`VerifyAuditChain`, and the offline `auditverify.Verify` with the checkpoint key.
Every read goes through a fresh core over a fresh `LocalStorage` (cold cache):
the warm latest-version cache is validated only by the newest row's
`(id, version_number, read_count, cache_epoch)`, so an in-place edit of its
ciphertext is invisible to a warm process (`TestPremise_WarmCacheMasksInPlaceEdit`).
Serving the original value is the sound direction, but reading through the warm
core would make the ciphertext cases vacuous.

## Completeness guard

`TestEveryColumnIsClassified` reads the live schema of the four damaged tables
and fails on a column that is neither damaged (`protected`) nor listed in
`unprotected` with a reason. A new column cannot be silently left out.

## Excluded classes

Two classes of reported cases are left out of the exhaustive runs while they are
under review (`excludedClasses` in `exhaustive_test.go`, named `class-a-*` and
`class-b-*`). They are tracked privately under the opaque refs `KTAMPER-1-A` and
`KTAMPER-1-B` (the `ref` field of each class). Every other case must be clean, and
the oracle still reports the excluded ones in the test log counts.
`TestExcludedClassesStillFire` fails when a class no longer matches any case:
remove it, and its ref, in the PR that fixes it. Class a matches only a
"returned different plaintext" result, so a panic after the metadata is damaged
is never excluded.

Oracle premise corrected during the build: the stored `event_time` text ends in a
zone-name label that the decoder ignores (`UTC` to `UTB` changes the bytes and
not the row). Such cases are detected by comparing the decoded row before and
after, and skipped as "no damage" (ARTIFACT of the first oracle draft, fixed in
the oracle, not in an assertion).

## Red proofs

No production file is edited. Each mutant is injected through an existing seam.

| Planted defect | Seam | Caught by | Test |
|---|---|---|---|
| decrypt ignores the row id (one fixed AAD for every row) | `ports.EncryptionProvider` wrapper | swap cases only; flip cases stay clean | `TestRedProof_DroppedBindingIsCaughtBySwapCases` |
| authentication failure ignored (stored bytes returned) | `ports.EncryptionProvider` wrapper | flip, truncate and extend cases | `TestRedProof_IgnoredAuthFailureIsCaughtByFlipCases` |
| audit verifier answers VALID for everything | `auditVerifier` function | every audit damage case | `TestRedProof_BlindAuditVerifierIsCaught` |

The green control for each is the unmutated `TestTamper_*` run on the same column.

## Fuzz target

`FuzzTamper` picks column, row, operation and position from the input bytes
(layout in the file header) and applies the same oracle. Seeds: every protected
column crossed with every operation class. A crashing input is written by the
toolchain into the package's `testdata/fuzz` directory (created only on a failure); do
not commit it, record its path and sha256.

    GOMAXPROCS=2 go test ./internal/tamperbind -run '^$' -fuzz FuzzTamper -fuzztime 480s -parallel 2

## What the oracle does NOT verify

- That the error is the right one: any error passes.
- The converse direction: that an undamaged or harmlessly damaged read still succeeds.
- Damage to two or more cells at once, or while the server runs concurrently
  (the fresh core simulates a restart or another replica only).
- A warm cache serving stale data after an out-of-band edit (original value:
  sound direction; see premise test).
- PostgreSQL: the oracle runs on SQLite (tmpfs) only. Postgres-only columns and
  server-side chain construction (`auditLinkedInsertSQL`) are not damaged.
- Columns outside the four tables: other encrypted columns (TOTP seed, dynamic
  secret admin DSN, API client secrets, tokens) have AAD tests at the primitive
  level (`internal/encryption/aad_auth_transplant_test.go`,
  `api_client_secret_aad_sweep_test.go`) but no stored-column oracle yet.
- Key material: wrapped DEK, KEK salt, key-set manifest. Crash and torn-write
  behaviour is covered by `internal/encryption/keymanager_*_fuzz_test.go`; a
  damaged-file oracle with a passphrase provider is not built. Hardware-backed
  keys (TPM-sealed KEK, cloud KMS) cannot be damaged from a test and are not
  exercised.
- Backup members: archive-level bit flips, truncation and reordering are covered
  by `internal/backupfmt` `TestArchiveBitFlip` and `FuzzI6OldArchiveMutation`.
  Not covered: swapping a member between two valid archives, and restoring a
  damaged store and then reading it.
- DEK-epoch swaps within one key lineage (a row sealed before a DEK rotation
  moved next to one sealed after): the foreign-key case uses a different
  installation key, not an older epoch of the same one.
- Audit rows removed or inserted (covered by `internal/auditverify` differential
  and exhaustive tests); this oracle changes cells only.
- Unauthenticated reachability of any finding: not traced to an HTTP/gRPC caller.
