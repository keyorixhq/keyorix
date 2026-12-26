- **INV-STORE-revoked-lease-keeps-no-credential** A dynamic-secret lease in status
  `revoked` or `revoke_failed` holds no issued credential: `RecordDynamicSecretLeaseRevocation` empties
  `credential_enc` and `credential_meta` in the same UPDATE that records status
  `revoked` or `revoke_failed`, for every caller (`RevokeLease`, the expiry sweep through it,
  `abortUnauditedLease`). Status, reason, error, `revoked_at`, `expires_at`, the
  role name and the audit row (`dynamic_lease.revoked`, committed with the lease
  columns by `commitOwingAudit`) are unchanged. Nothing reads the credential after `IssueLease`
  returns it, and a retry of a `revoke_failed` lease revokes by `role_name`. Why: FABLE-INFOSEC-DATA-1 F6. The ciphertext of a dead credential
  stayed in the row, in every backup and in every key sweep. Guard:
  `internal/storage/store`
  `TestRecordDynamicSecretLeaseRevocation_ClearsCredential` (SQLite,
  and PostgreSQL when `KEYORIX_TEST_PG_DSN` is set) and `internal/core`
  `TestDynamicSecrets_RevokeLease_ClearsStoredCredential` (revoke, and a
  revoke_failed then a successful retry, both read back from the table).
