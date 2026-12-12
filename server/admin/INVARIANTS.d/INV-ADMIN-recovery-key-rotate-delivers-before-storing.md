- **INV-ADMIN-recovery-key-rotate-delivers-before-storing** `keyorix-server admin recovery-key
  rotate` never stores a verifier for a key it has not delivered, and never writes the plaintext
  key to stdout or stderr outside the terminal ceremony (`server/admin/recovery_key.go`,
  `recovery_key_unattended.go`, ADR-108 Amendment 1 "Without a terminal"). Unless stdin and
  stdout are both terminals, it refuses before a key is generated when neither
  `--recovery-key-file` nor `--recipient` is given. `--recovery-key-file` (the only flag that
  writes the plaintext key; refused together with `--recipient` or `--output`) writes the
  recovery sheet under the rules of `writeRecoverySheet` (outside the data directories, never
  over an existing name, 0600, synced, read back) and `--recipient` encrypts the key and writes
  the ciphertext to `--output` (synced) or to the output (the write is checked; a closed stdout,
  which the Go runtime reopens on the null device, is refused up front). Only then is the
  verifier stored, and only if the stored record is still the one read at the start. A failed
  delivery, a signal before the write or a failed write leaves `recovery_key_records` as it
  was and removes the file the run wrote. Why: without a terminal rotate stored the verifier
  and then printed the key, so a key that went to a pipe, a log or nowhere (stdout closed)
  became the only one that worked. Guard: `recovery_key_unattended_test.go`
  (`TestRotateUnattended_NoDestination_Refused`, `_ConflictingFlags_Refused`,
  `_RecoveryKeyFile_FailureStoresNothing`, `_RecoveryKeyFile_StoresAfterTheSheet`,
  `_RecoveryKeyFile_NotStored_SheetRemoved`, `_Recipient_FailureStoresNothing`,
  `_Recipient_DeliveredThenStored`) and, against the built binary with real pipes and a closed
  stdout, `server/admin_recovery_key_noterminal_integration_test.go`. Not covered: a `kill -9`
  or power loss between the delivery and the write leaves a file holding a key that was never
  activated (the next rotate reports the unchanged generation). `admin recover-admin` and
  `admin reset-mfa` follow the same order for their one-time password
  (INV-ADMIN-otp-delivered-before-stored).
