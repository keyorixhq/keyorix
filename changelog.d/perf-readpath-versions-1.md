### Changed
- **A secret read no longer slows down as the secret gains versions.** The read-path cache validated its latest-version entry with an aggregate over every version of the secret (count, highest number, summed read counts and cache epochs), so a cache hit visited one heap page per version. It now reads the newest version row alone, through the existing `(secret_node_id, version_number)` unique index, at the same cost for one version or a thousand. No migration and no extra write cost. A write to an older version no longer evicts the entry; nothing it serves changed.

### Internal
- **The latest-version generation includes the row id.** If the newest version were deleted and written again under the same number (no product code path does this, only direct database edits), the old aggregate read the same four values and a warm entry kept serving the deleted row until the cache TTL; ids are never reused, so the new generation moves.

### Testing
- `TestVersionsGeneration_EveryNewestRowMutationMovesIt` and `TestGetLatestSecretVersion_RecreatedNewestVersionIsNotServed` (SQLite and Postgres) check that every write to the cached row moves the generation; `TestVersionsGeneration_ColumnsComeFromHighestVersionNumber` checks that each dialect's statement reads the highest version's row when rows were written out of version order; `TestVersionsGeneration_CostIndependentOfVersionCount_Postgres` checks that the statement touches as many buffers for 300 interleaved versions as for one.
