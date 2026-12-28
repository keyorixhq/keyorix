- **INV-STORE-purge-locks-eligible-parents** `PurgeDeletedUsersBefore` and
  `PurgeDeletedProjectsBefore` read their eligible ids with `SELECT ... FOR UPDATE`
  ordered by id on PostgreSQL (`lockPurgeCandidates`) before any child delete, so a
  `RestoreUser` / `RestoreProject` on another connection waits for the purge to
  commit, then matches no row and answers not found. Never a restored parent whose
  children the purge already deleted. SQLite is single-writer and needs no lock.
  Why: C8 of FABLE-INFOSEC-RACE-1 (decision D-2 (a)). Under READ COMMITTED every
  purge statement re-read `deleted_at`, so a restore committing between the child
  deletes and the parent delete left a live user without its role grants, group
  memberships and owned rows, and a live project without its grants, memberships
  and dynamic-secret configs. Guard: `internal/storage/store`
  `TestPurgeDeletedUsersBefore_ConcurrentRestoreWaitsAndFindsNoUser_Postgres` and
  `TestPurgeDeletedProjectsBefore_ConcurrentRestoreWaitsAndFindsNoProject_Postgres`
  (PostgreSQL, `KEYORIX_TEST_PG_DSN`; two pools, the restore starts right before
  the parent delete). Not covered: `PurgeDeletedSecretsBefore` has the same shape
  and no lock yet; a restore of an object older than the purge cutoff is not
  refused (D-2 (b)).
