- **INV-ENCRYPTION-sqlite-dek-epoch-at-boot** On SQLite, as on PostgreSQL, a populated database
  refuses to boot under a wrong-key DEK. `StartDEKEpochGuard` verifies the DEK epoch
  (`system_metadata["dek.epoch"]`, a fingerprint, `dek_epoch.go`) at boot on SQLite too: it
  returns a wrapped `ErrDEKEpochMismatch` when this server's DEK fingerprint is not the database's
  recorded epoch, seeds an absent epoch only after this DEK decrypts the newest encrypted secret
  version (`probeDecryptsNewestSecretVersion`, which pages past versions written while encryption
  was disabled — so an old `dek.key` loads unchanged, no file-format change, and self-seeds) or,
  when there is none, the first encrypted row of every other swept table that holds one
  (`verifyDEKBeforeSeeding` over `sweptTableReaders`: tokens, MFA secrets, dynamic-secret
  credentials, channel URLs, CA and ACME keys; a value that is not a ciphertext envelope is
  plaintext under no DEK and is skipped), and a database with no DEK-encrypted row seeds cleanly.
  No database column is KEK-wrapped (the KEK wraps `dek.key` only). SQLite is single node, so there is
  **no watcher goroutine and no write fence** (unlike the PostgreSQL path, see
  [[INV-ENCRYPTION-dek-epoch-cross-replica]]) — the check is boot-time only, and the handle is not
  kept. A SQLite DEK rotation keeps the epoch consistent by setting it to the new DEK's fingerprint
  in the sweep's own transaction (`setDEKEpochOnSQLiteRotation`), atomically with the re-encryption
  and never through a `rotating:<old>` fenced state. A restore is untouched: it installs the
  archive's database image (carrying its own epoch row) and the archive's key files together as one
  consistent set, so the restored epoch always names the restored DEK. Why: fuzz-corpus#195 /
  KEYCOMMIT-2 item 4 (`wrapKey` is not key-committing, so one `dek.key` can open under two KEKs to
  two DEKs — on SQLite a populated database could boot under the second DEK, splitting rows across
  two DEKs). That includes an older release's DEK rotation that crashed after its sweep with its pending DEK moved aside (`dek.key.unbound-pending-<UTC>`): its rows are under that DEK, so the start refuses, with or without an epoch row, and the refusal names the moved-aside file (`movedAsidePendingDEKHint`, KEY-LOCK-TAILS-1 item 3). Guard: `key_commitment_epoch_db_test.go:TestKeyCommitment_EpochGuard_SQLite` (never
  SKIPs — SQLite is the default backend), `dek_epoch_test.go:TestDEKEpoch_SQLiteBootSeedsAndRotationKeepsEpoch`,
  `rotation_protocol_sqlite_start_test.go:TestStartDEKEpochGuard_SQLiteRecordsRotationProtocol`,
  `rotation_marker_legacy_sqlite_epoch_test.go:TestDEKEpoch_SQLiteRefusesAMovedAsideLegacyRotation`,
  `dek_epoch_seed_any_dek_test.go:TestDEKEpoch_SeedRefusesWrongDEKWithoutSecretVersions` (a tokens-only,
  an MFA-only and a plaintext-page-first database refuse a wrong DEK; SQLite never skips, the PostgreSQL
  half is pg-gated) and `TestDEKEpoch_SeedsWhenNoRowIsDEKEncrypted` (KEY-EPOCH-TAILS-1 item 1).
  **Not covered**: an encrypted column outside the swept set (`TestSweptModels_MatchSweptFields` and
  `sweep_completeness_test.go` keep the set to every `Encrypted*`/`*Enc` model field; a column named
  otherwise is not seen). Also not covered: the PostgreSQL watcher/fence runtime path ([[INV-ENCRYPTION-dek-epoch-cross-replica]],
  pg-gated tests); concurrent boots of one SQLite file (single node by construction — one process
  holds the database and `dek.lock`); a corrupted/garbage epoch row (treated as a plain mismatch,
  which refuses the boot — fail closed); the value-AEAD key commitment (this binds the DEK to the
  database, not a colliding secret-value ciphertext). See also [[INV-ENCRYPTION-rotation-protocol-never-older]].
<!-- section: First-boot / cross-process coordination -->
