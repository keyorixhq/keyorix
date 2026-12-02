- **INV-AUDITVERIFY-superseded-key-never-tamper-never-valid** A high-water mark that fails
  its signature under the supplied checkpoint key is BROKEN, except when the supplied key
  is proven superseded: an `audit_key_transitions` record's old-key MAC verifies under it
  (a DB-only actor cannot forge that), the mark claims a version other than that record's
  old one and equal to the latest record's new one, no later record rotates back to the
  key's version, and at least one checkpoint after the one the record names exists and
  none of them verifies under the key. What that record certified under the key's MAC is
  then enforced and its failure is BROKEN: `chain_valid` (with the recorded reason), the
  certified count, the head event and its hash, and the recorded checkpoint's digest (a
  retention gap the key cannot authenticate excuses only the count and a head below the
  first surviving row). Otherwise the run is INDETERMINATE (exit 2,
  `ReasonCodeCheckpointKeySuperseded`), never VALID; the verification state row's
  signature is not checked and `NotProven` says only the record's head was covered. A
  modified mark under the current key stays BROKEN after a rotate-back, with a pending
  (prepared, not completed) record, with a forged record appended, with a forged old-key
  MAC, and with a pending record plus a broken or appended checkpoint row when anything up
  to the record's head changed (#4979 review F1). Residual, pinned by the `(residual)`
  cases: with a record the current key signed in an earlier rotation away from it (a
  pending record, or a rotate-back whose later records were deleted), changes AFTER that
  record's head, with every checkpoint the key signed since deleted or broken, read
  INDETERMINATE rather than BROKEN. Why: #4922 (a pre-rotation key read as tampering).
  Guard: `TestStaleCheckpointKey_SQLite`, `TestStaleCheckpointKey_Postgres`
  (`stalekey_test.go`), `TestKeyTransition_NormalRotationValidOffline`, and
  `TestRotateKEK_PreRotationCheckpoint_OfflineVerify` (`internal/encryptionops`, the real
  rotate-kek).
