- **INV-STORE-secret-metadata-cache-evicted-on-delete** Every path that deletes
  secret nodes (`DeleteSecret`, which also deletes folders, `DeleteProject`,
  `DeleteProjectIfEmpty`, `DeleteEnvironment` for the live nodes left in the environment,
  `PurgeDeletedSecretsBefore`) evicts those secrets' node, latest-version (ciphertext) and
  schedule cache entries AFTER the outermost transaction commits, through
  `evictDeletedSecrets`: a store running inside `WithTransaction` queues the IDs
  (`pendingEvictions`) and `WithTransaction` flushes them only after the real commit, so
  a rollback evicts nothing and a savepoint's release evicts nothing. Every fill takes
  `cache.token()` BEFORE its database read and publishes through `set*At(tok, ...)`,
  which refuses when an eviction happened since, so a read that began before the delete
  committed cannot put the row back. Why: #5924 — a deleted secret's ciphertext stayed
  served-adjacent and resident until the TTL, on every delete path.
  Guard: `internal/storage/store` `TestDeleteSecret_EvictsCachedNodeVersionAndSchedule`,
  `TestDeleteSecret_FolderIsEvicted`, `_ViaWithTransactionEvictsAfterCommitOnly`,
  `TestDeleteProject_EvictsEverySecretOfTheProject`,
  `TestDeleteEnvironment_EvictsNonActiveNodesLeftInIt`,
  `TestPurgeDeletedSecretsBefore_EvictsPurgedSecrets`,
  `TestSecretMetadataCache_FillStartedBeforeEvictionIsRefused`,
  `TestSecretCacheFillsAreEvictionGuarded` (no fill site may use the unguarded setters).
