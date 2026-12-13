- **INV-STORE-version-cache-sees-ciphertext-rewrite** A warm latest-version cache entry
  never outlives an in-place rewrite of its ciphertext. The generation that validates it
  is the newest version row's `(id, version_number, read_count, cache_epoch)`
  (`versionsGenerationSQL`, the one statement per dialect behind `liveVersionsGeneration`,
  `scheduleAndVersionsSQL` and the read-path prefetch statements; see
  INV-STORE-version-generation-reads-one-row), and the only code that
  rewrites `secret_versions.encrypted_value` in place, the DEK-rotation sweep
  (`internal/encryption/sweep.go`), raises `secret_versions.cache_epoch` for every row it
  rewrites, in the same transaction. The signal is read from the database, so every
  replica, not only the process that swept, misses on its next hit; it is a column of the
  row each hit already reads, not a statement. A decrypt failure after a sweep
  stays an error: nothing here falls back to the pre-sweep copy or to a retry under
  another key. Why: DEK-SWEEP-CACHE-1, the gap named since #2764. The sweep moves none of
  the other terms, so a warm entry kept serving ciphertext under the retired DEK:
  the same plaintext while the process still held the old key, a decrypt error once it
  held only the new one.
  Guard: `internal/storage/store` `TestDEKSweepCache_OldKeyRetained`,
  `TestDEKSweepCache_OldKeyDestroyed` (SQLite and Postgres, two replicas),
  `internal/solewriter` `TestSingleWriter_DEKSweepVsLatestVersionCache`,
  `internal/storage` `TestSecretVersionCacheEpoch_FreshInstallAndUpgrade_{SQLite,Postgres}`;
  family guard `TestSecretVersionCiphertextWriters_AreOnlyTheSweep` (fails on a second
  writer of the ciphertext columns, or when the sweep stops raising the epoch).
  **Not covered**: an `admin encryption rotate` run from a release older than this one
  rewrites ciphertext without raising the epoch (a warm entry then lives at most
  `secretMetaCacheTTL`, as before); a ciphertext writer in SQL outside Go files; and the
  other DEK-encrypted tables, which have no read-path value cache in this package.
