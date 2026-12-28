- **INV-STORE-environment-purge-leaves-no-orphans** `PurgeDeletedEnvironmentsBefore`
  (an environment deleted on its own, its project kept) leaves no row that references a
  purged environment except a classified historical record. Every column that holds an
  `environments.id` (found from the reference edges restore checks and by the column
  name `environment_id`) is exactly one of: deleted in the same transaction through
  `EnvironmentPurgeCascades` (user, group and machine-identity role grants of both
  shapes, dynamic-secret configs and leases, rotation policies) with the children of
  those tables through `EnvironmentPurgeIndirectCascades` (a lease of the environment's
  config), a hold through `EnvironmentPurgeHolds` (any secret node naming it keeps the
  environment out of the purge), or kept as `backupfmt.HistoricalReferences` with
  Parent `environments` and a reason (`access_review_items.environment_id`). A lease in
  status `active` or `revoke_failed` of the environment or of its configs also holds it
  back. Every delete re-applies the eligibility predicate and the holds, so a concurrent
  restore still wins. Each purge also deletes the CASCADE rows that name an environment
  id with no environments row (left by versions that deleted only the row), except a
  live lease and the config it names. Why: ENV-PURGE-REFS-1 (FABLE-INFOSEC-PR6076-1
  F-2). The purge deleted only the environments row, so `admin restore` refused every
  later archive and a grant could come to life on a reused id. Guard:
  `internal/backupfmt` `TestEnvironmentReferencesAreClassified` (derived from
  `storage.AllModels()`: fails on an unclassified, doubly classified or stale column and
  on an unlisted child of a table the purge deletes from) and
  `TestEnvironmentPurge_LeavesNoDanglingReference` (one row in every table that
  references the environment, the real purge order, then restore's own check finds
  nothing); `server/admin` `TestAdminBackupRestore_AfterEnvironmentPurge` (real delete,
  purge, backup and restore); `internal/storage/store`
  `TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences`,
  `TestPurgeDeletedEnvironmentsBefore_HeldBack`,
  `TestPurgeDeletedEnvironmentsBefore_SweepsOrphansOfEarlierPurges` and
  `TestConcurrency_PurgeDeletedEnvironmentsBefore_RestoreWinsRace` (SQLite, and
  PostgreSQL when `KEYORIX_TEST_PG_DSN` is set).
