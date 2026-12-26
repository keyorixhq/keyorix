- **INV-ADMIN-restore-never-reissues-purged-id** Every `admin restore` raises the id counter
  of each parent a purge keeps historical references to (`projects`, `users`, `secret_nodes`,
  `secret_versions`: the Parents of `backupfmt.HistoricalReferences`, plus `projects` and
  `environments` named by `personal_access_tokens.project_scope` / `environment_scope`) to at
  least the largest id such a column still names, in the load transaction
  (`server/admin/restore_historical_id_floor.go`: Postgres through
  `raisePostgresHistoricalIDFloors` after `resyncPostgresSequences`, SQLite through
  `raiseSQLiteHistoricalIDFloors`, which refuses a table without AUTOINCREMENT when a floor is
  needed). The counter never moves backwards. Why: REVIEW-6076 MEDIUM-1. A restore onto a clean
  host took each counter from MAX(id) of the restored rows, so after purging the newest project
  the next `CreateProject` took the purged id: its admins could list, re-activate and mint tokens
  for the purged project's machine identity (which may hold roles in other projects) and read its
  audit trail. Guard: `server/admin`
  `TestRestore_AfterProjectPurge_DoesNotReissuePurgedProjectID` (real purge, backup, restore onto
  a clean host, then `CreateProject`) and `TestRaiseHistoricalIDFloors_EveryParent` (every parent,
  never backwards, idempotent); SQLite, and PostgreSQL when `KEYORIX_TEST_PG_DSN` is set. The
  second test fails when a new historical parent is added without a row in it.
