- **INV-ENCRYPTION-stored-version-check-reads-only-and-names-ids** `Service.VerifyStoredSecretVersions`
  (`admin validate --decrypt-secrets`) only SELECTs, decrypts every `secret_versions` row with the loaded
  DEK and reports a failing row as ids (row, secret, version) plus a fixed reason phrase: never a value,
  a byte of ciphertext or metadata, or a JSON or cipher error text (a JSON syntax error quotes the
  offending byte). It classifies a row from its `encryption_metadata` exactly as the core read path's
  `versionMetadataStatus` does, so a row a read refuses (plaintext marker while encryption is enabled,
  damaged metadata) is a failure, never "healthy plaintext". It does not stop at the first failure, and
  it does not claim that envelope fields decryption neither authenticates nor needs (`encrypted_at`,
  the `key_version` label) are intact. Why: DB-INTEGRITY-1 item 3. Guard:
  `internal/encryption/verify_stored_versions_test.go` (`TestVerifyStoredSecretVersions_*`: every reason,
  no values in the report, nothing written, wrong key fails every row, the unauthenticated-field limit),
  `TestSecretVersionMetadata_AgreesWithTheReadPath` (`internal/core`), and
  `server/admin/validate_decrypt_secrets_test.go` (database file hash unchanged, ids only in the output).
