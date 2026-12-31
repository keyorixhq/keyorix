- **INV-LICENSE-replica-fingerprint-warns-on-lasting-disagreement** `FingerprintKeeper.Observe`
  records this replica's licence state and token SHA-256 (never the token) under
  `system_metadata` key `license_fingerprint` by compare-and-set when it first runs or its own
  value changed, never warning at a write; otherwise a stored value different from its own seen
  at two observations in a row is logged once as a `WARNING`, and agreement after it once; a
  storage fault is logged and returned and never changes what the licence grants. Why:
  FABLE-INFOSEC-LICENSE-1 F7. Guard:
  `internal/license/fingerprint_test.go:TestFingerprint_RealStorageReplicasDisagree` (SQLite,
  and PostgreSQL with `KEYORIX_TEST_PG_DSN`), `TestFingerprint_RollingRenewalLogsNothing`,
  `TestFingerprint_StorageFaultIsLoggedNotFatal`, `TestFingerprint_CorruptStoredValueIsOverwritten`,
  `TestFingerprintOf`. Does NOT protect against a replica that writes a false fingerprint (any
  actor who can write the database), or detect a disagreement shorter than two intervals.
