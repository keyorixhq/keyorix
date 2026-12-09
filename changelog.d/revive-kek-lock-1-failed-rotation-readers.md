### Testing

- A KEK rotation or DEK re-wrap that fails at any of its key-file write, rename or directory-fsync
  steps is now tested while readers run: readers are not blocked, keep the old keys byte for byte
  (nothing published, nothing wiped), and the failed operation releases its locks so a retry runs.
  The key-manager lock split from #4376 is recorded as invariant
  `INV-ENCRYPTION-keymanager-readers-skip-rotation-io`.
