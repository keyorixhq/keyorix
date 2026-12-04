- **INV-AUDITVERIFY-stale-key-reason-never-softens-verdict** A high-water mark that fails
  its signature under the supplied checkpoint key is BROKEN (exit 1) whatever the key; only
  the reason differs. It names the supplied key's version and the row's ("re-export the key
  after every rotate-kek ...") only when a key transition record's old-key MAC verifies
  under the supplied key, so a holder of that key signed that a later epoch replaced it, and
  the row claims another version. Every other failure (the current key, a key no record
  names, a row tampered to claim the supplied key's own version, a malformed transitions
  row) keeps the tamper wording. Why: #4922, a key exported before `rotate-kek` read as a
  tamper. Guard: `stale_checkpoint_key_test.go` (`TestStaleCheckpointKey_*`, verdict and
  `ExitCode()` asserted in every case), `internal/encryptionops`
  `TestRotateKEK_PreRotationCheckpoint_OfflineVerify` (real `rotate-kek`, real key versions).
  The same holds for an accepted-loss seal record (`rotate-kek` re-signs it): it stays
  unauthenticated and the run BROKEN, and the stale-key reason is used only when a record
  proves the supplied key replaced AND the seal claims the version that record or a later
  one introduced (a seal claiming the supplied key's own version, or one no record names, is
  a tamper). Guard: `stale_checkpoint_key_seals_test.go` (`TestStaleCheckpointKey_Seals_*`,
  SQLite and PostgreSQL).
