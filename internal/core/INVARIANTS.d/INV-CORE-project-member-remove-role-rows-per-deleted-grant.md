- **INV-CORE-project-member-remove-role-rows-per-deleted-grant** A grant is recorded
  as `role.removed` once, by the removal that deleted it. `RemoveProjectMember` lists the
  member's grants (any environment) under the project's admin-guard key but outside its
  transaction, then records one row for each grant it listed, so a per-role
  `RemoveUserRole` of an environment-scoped grant (which took no lock) could delete and
  record the same grant between that read and the bulk delete, and both wrote the row.
  `withUserRoleRemovalGuards` now takes `projectAdminGuardLockKey` inside the write
  transaction for an environment-scoped removal too (`projectKeyFence`, no last-admin
  check: such a grant carries no roles.assign authority), so the two removals serialize;
  the later one finds the grant gone (`ErrRoleNotAssigned`, no row). Project-scope
  removals already held the key. Why: a grant removed by one call showed twice in the
  audit trail (AUDIT-ROWS-TAILS-2, leftover of #5446). Guard:
  `project_member_remove_audit_race_postgres_test.go`
  (`TestRemoveProjectMember_ConcurrentEnvGrantRemoval_OneRowPerGrant_Postgres`: two
  replicas, replica A paused between its read and its delete, replica B removes the
  environment-scoped grant; PostgreSQL only). **Not covered**: `AssignUserRole` takes no
  project key, so a grant it adds between the read and the bulk delete is deleted
  without a row (the read is still outside the transaction).
