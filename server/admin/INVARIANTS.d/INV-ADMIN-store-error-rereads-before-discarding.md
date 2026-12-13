- **INV-ADMIN-store-error-rereads-before-discarding** When storing a credential it has already
  delivered returns an error, `admin recovery-key rotate` (unattended and ceremony) and `admin
  recover-admin` / `admin reset-mfa` re-read the stored record before acting on the error
  (`recoveryKeyStoredAfterError`, `otpStoreOutcome`). Record holds the new verifier or hash: the
  run reports success, and the recovery sheet or `--recovery-key-file` output is kept. Record
  does not: the old behaviour (sheet deleted, password called void). Re-read fails: the outcome
  is unknown, the delivered key is KEPT and the error says so. Why: a commit whose acknowledgement
  was lost returns an error although the write is stored, and deleting the sheet then destroyed
  the only copy of the key that now works (REVIEW-5378-DEEP-1 LOW-2). Guard:
  `admin_store_ambiguous_commit_test.go`, `admin_store_reread_fails_test.go`. Not covered: an
  encrypted key printed to stdout with `--recipient` cannot be taken back either way; only the
  message changes.
