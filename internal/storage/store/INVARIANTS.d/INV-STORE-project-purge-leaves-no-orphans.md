- **INV-STORE-project-purge-leaves-no-orphans** `PurgeDeletedProjectsBefore` leaves
  no row that references a purged project except a classified historical record.
  Every column that holds a `projects.id` (found from the reference edges restore
  checks and by the column name `project_id`) is exactly one of: deleted by the
  purge's own statements (user, group and machine-identity roles, and through
  `purgeProjectChildren` dynamic-secret configs and leases, invitations with their
  setup tokens, memberships), deleted in the same
  transaction through `ProjectPurgeCascades` (access requests with their approvals,
  notifications, rotation policies, secret dependencies, project-scoped group
  memberships), cleared through `ProjectPurgeNullifies`
  (`machine_identities.cascade_suspended_project_id` and its timestamp), or kept as
  `backupfmt.HistoricalReferences` with Parent `projects` and a reason (audit
  events, break-glass activations, access-review campaigns, a machine identity's
  home project, connector bindings), which restore's dangling-reference check
  skips. Pending global invitations lose the purged project from their assignment
  snapshot in the same transaction, and one left with no grant is revoked. Every
  cascade delete re-applies the eligibility predicate, so a concurrent restore
  still wins. Why: PURGE-LIFECYCLE-2. Every archive taken after a project purge was
  refused by `admin restore` (dangling `projects` references, no override). Guard:
  `internal/backupfmt` `TestProjectReferencesAreClassified` (derived from
  `storage.AllModels()`: fails on an unclassified, doubly classified or stale column
  and on an unlisted child of a purged table) and
  `TestProjectPurge_LeavesNoDanglingReference` (one row in every table that
  references a project, the real purge order, then restore's own check finds
  nothing); `internal/storage/store`
  `TestPurgeDeletedProjectsBefore_ProjectReferences` and
  `TestPurgeDeletedProjectsBefore_DropsPurgedProjectFromPendingGlobalInvitations`
  (SQLite, and PostgreSQL when `KEYORIX_TEST_PG_DSN` is set). A restore never
  issues a purged project id again: INV-ADMIN-restore-never-reissues-purged-id.
