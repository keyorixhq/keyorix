- **INV-AUDITVERIFY-superseded-key-never-tamper-never-valid** A high-water mark that fails
  its signature under the supplied checkpoint key is BROKEN, except when the supplied key
  is proven superseded: an `audit_key_transitions` record's old-key MAC verifies under it
  (a DB-only actor cannot forge that), the mark claims a version other than that record's
  old one and equal to the latest record's new one, no later record rotates back to the
  key's version, and the latest checkpoint does not verify under the key. That run is
  INDETERMINATE (exit 2, `ReasonCodeCheckpointKeySuperseded`), never VALID; the
  verification state row's signature is then not checked and `NotProven` says so. A
  modified mark under the current key stays BROKEN, including after a rotate-back, with a
  pending (prepared, not completed) record, with a forged record appended, or with a
  forged old-key MAC. Why: #4922 (a pre-rotation key read as tampering). Guard:
  `TestStaleCheckpointKey_SQLite`, `TestStaleCheckpointKey_Postgres` (`stalekey_test.go`),
  `TestKeyTransition_NormalRotationValidOffline`, and
  `TestRotateKEK_PreRotationCheckpoint_OfflineVerify` (`internal/encryptionops`, the real
  rotate-kek).
