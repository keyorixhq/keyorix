### Fixed
- **Auth-encryption DEK-rotation recovery without a database now refuses and keeps
  `dek.key.pending`.** Before, an auth-encryption handler that had no database took the
  remote-storage path and deleted the pending DEK file. After a committed rotation sweep that
  file is the only copy of the key the rows are sealed under. Recovery now returns
  `ErrRecoveryNeedsDatabase` and leaves the file in place
  (`TestAuthEncryptionRecoverInterruptedRotation_NilDBKeepsPendingDEK`, internal/encryption).
  No current command reached this path: `auth-encryption rotate` and `migrate` open the
  database before they run recovery, and `enable` runs none. The fix makes sure a future caller
  fails closed. The related `auth-encryption enable` change, which takes the key lock before
  it opens the database, shipped with KEY-LOCK-TAILS-2.
