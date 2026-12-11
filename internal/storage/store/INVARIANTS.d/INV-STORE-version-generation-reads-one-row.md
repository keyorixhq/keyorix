- **INV-STORE-version-generation-reads-one-row** The generation that validates a warm
  latest-version cache entry is read from the newest version row alone: its
  `(id, version_number, read_count, cache_epoch)`, found with one step on
  `uniq_secret_versions_node_version` (`versionsGenerationSQL`, behind
  `liveVersionsGeneration`, `scheduleAndVersionsSQL` and the read-path prefetch
  statements; one statement per dialect: `ORDER BY version_number DESC LIMIT 1` wrapped in
  an aggregate on Postgres, `MAX(version_number)` with bare columns on SQLite, which takes
  them from the max row). A secret with no version reads as the zero generation (NULLs on
  SQLite, read as zero). The entry caches only that row, so every write
  that changes what it serves moves the generation: a new version (id, version_number),
  removing the newest version or purging all of them (id, or zero), the newest version
  removed and written again under the same number (id; ids are never reused: a PG
  sequence, `AUTOINCREMENT` on SQLite), a read-count increment on it (read_count) and an
  in-place ciphertext rewrite (cache_epoch, INV-STORE-version-cache-sees-ciphertext-rewrite).
  A write to an older version moves nothing, and the entry it keeps serving is still what
  a fresh read returns. The statement's cost does not grow with the secret's version
  count. Why: PERF-READPATH-VERSIONS-1. The previous `(count, max, sum, sum)` aggregate
  visited one heap page per version on every hit, and it read the same four numbers when
  the newest version was removed and written again under the same number, so the warm
  entry served the removed row.
  Guard: `internal/storage/store` `TestVersionsGeneration_EveryNewestRowMutationMovesIt`,
  `TestGetLatestSecretVersion_RecreatedNewestVersionIsNotServed`,
  `TestVersionsGeneration_ColumnsComeFromHighestVersionNumber` (SQLite and Postgres; the
  last writes rows out of version order),
  `TestVersionsGeneration_CostIndependentOfVersionCount_Postgres` (buffers of the
  statement for 300 interleaved versions against one). **Not covered**: the SQLite
  statement's cost (no buffer counter; `BenchmarkGetLatestSecretVersion_CacheHit` shows
  it, nothing fails on it); a writer that
  changes the newest row's `encrypted_value` without raising `cache_epoch` (guarded
  separately by `TestSecretVersionCiphertextWriters_AreOnlyTheSweep`); a schema without
  the unique `(secret_node_id, version_number)` index (startup refuses it,
  `ensureSecretVersionIndex`).
