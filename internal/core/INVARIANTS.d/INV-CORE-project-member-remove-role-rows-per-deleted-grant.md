- **INV-CORE-project-member-remove-role-rows-per-deleted-grant** A grant is recorded
  as `role.removed` once, by the removal that deleted it. `RemoveProjectMember` lists the
  member's grants (any environment) inside its write transaction, after the project's
  admin-guard key and the member's user row (`lockUserRowsOn`, the row every direct grant's
  fence takes first), and records one row for each grant it listed. Before AUDIT-TAILS-DEC-3
  the read ran outside the transaction, so a per-role `RemoveUserRole` of an
  environment-scoped grant (which took no lock) could delete and record the same grant
  between that read and the bulk delete, and both wrote the row; and a grant `AssignUserRole`
  committed in that window (it takes no project key) was deleted with no row. The user row
  lock closes the second: a grant committed before it is listed, a grant attempted after it
  waits for the removal and survives it.
  `withUserRoleRemovalGuards` now takes `projectAdminGuardLockKey` inside the write
  transaction for an environment-scoped removal too (`projectKeyFence`, no last-admin
  check: such a grant carries no roles.assign authority), so the two removals serialize;
  the later one finds the grant gone (`ErrRoleNotAssigned`, no row). Project-scope
  removals already held the key. Why: a grant removed by one call showed twice in the
  audit trail (AUDIT-ROWS-TAILS-2, leftover of #5446). Guard:
  `project_member_remove_audit_race_postgres_test.go`
  (`TestRemoveProjectMember_ConcurrentEnvGrantRemoval_OneRowPerGrant_Postgres`: two
  replicas, replica A paused between its read and its delete, replica B removes the
  environment-scoped grant; PostgreSQL only). Guard (AUDIT-TAILS-DEC-3):
  `project_member_remove_assign_race_postgres_test.go`
  (`TestRemoveProjectMember_ConcurrentAssign_EveryDeletedGrantHasOneRow_Postgres`: replica A
  paused before its bulk delete, replica B grants the member another project role; red at base,
  3 grants deleted, 2 rows). Break-glass activation (`grantBreakGlassTx`, un-gated by design,
  no SoD fence) takes the user row first too (ADMIN-ORDER-TAILS-1). Guard:
  `project_member_remove_break_glass_race_postgres_test.go`
  (`TestRemoveProjectMember_ConcurrentBreakGlass_EveryDeletedGrantHasOneRow_Postgres`: replica A
  paused before its bulk delete, replica B activates break-glass for the member past the
  project key, as after a lost named-lock connection; red at base, 3 grants deleted, 2 rows).
  **Not covered**: a writer that inserts a project `user_roles` row without locking the user
  row; nothing makes a new grant path take it; an expired grant is deleted by the bulk
  delete but not listed (`ListProjectRoleAssignments` filters expired rows), so it gets no row.
