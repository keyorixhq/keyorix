- **INV-STORAGE-sensitive-columns-not-json** Every model field holding a secret at
  rest (password and token hashes, ciphertexts and their decryption metadata, the
  PKCE verifier) is listed in `models.SensitiveColumns()` and never reaches a
  model's JSON, as a value or as a key, so marshalling a raw model (a handler, an
  export, a log line) cannot leak it. Every string/[]byte field of every table model
  (`storage.AllModels()`) whose name ends in a secret-bearing suffix is either
  registered or recorded as not sensitive with a reason. A registered column still
  travels in backups: the archive writer reads raw columns, not the model's JSON.
  Why: FABLE-INFOSEC-DATA-1 F18. `MFARecoveryCode.CodeHash` and
  `SSOLoginState.CodeVerifier` serialised to JSON, and the hand-written list
  guarding the other fields had no way to notice a new one. Does not catch: a
  secret in a field whose name has none of the suffixes. Guard:
  `internal/storage/models` `TestSensitiveColumnsAreNotJSONSerialized` and
  `TestSensitiveColumnRegistryIsComplete`; `internal/backupfmt`
  `TestSensitiveColumnsSurviveBackupRestore`.
