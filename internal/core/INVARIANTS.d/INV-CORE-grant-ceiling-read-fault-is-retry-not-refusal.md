- **INV-CORE-grant-ceiling-read-fault-is-retry-not-refusal** A storage read that FAILS while
  the grant ceiling judges the actor (`requireGranterHoldsRolePermissions`,
  `requireGranterHoldsRolePermissionsNoBaseline`, the self pre-check
  `requireSelfGrantCeilingAfterRemovals`) or while a role-set replacement reads the set it
  replaces (`replaceUserRoleSet`, `SetProjectMemberRole`) is `ErrStorageReadUnavailable`
  (`grantCeilingReadFault`): never `ErrPermissionDenied` (the actor was not judged), never an
  untyped error the transports answer 500, and its client text is the fixed sentinel text, not
  the driver's. A positive not-found and an already classified fault pass through unchanged.
  The refusal stays fail-closed: nothing commits. REST answers 503 `storage_unavailable` with
  `Retry-After` on `PUT /users/{id}/roles` and `PUT /projects/{id}/members/{userId}`. Why: #3938
  (and its pre-commit-1 tail): a fault read as "you no longer hold the authority" told the
  operator to stop retrying. Guard: `TestReplaceUserRoleSet_ReadFaultBeforeCommit1_IsStorageUnavailable`,
  `TestSetProjectMemberRole_ReadFaultBeforeCommit1_IsStorageUnavailable` (SQLite and Postgres),
  `TestGrantCeilingReadFault_KeepsNotFoundAndRefusals`, `TestReplaceUserRoleSet_GranterReadFaultInCommit2_IsRetrySafeFault`
  (commit 2), and in `server/http` `TestUpdateUserRolesHTTP_CeilingReadFault_Is503`,
  `TestUpdateProjectMemberHTTP_ReadFaultBeforeCommit1_Is503`. **Not covered**: the other
  callers of the ceiling (group, machine, JIT, invitation, membership grants) now return the
  same typed error and fixed text, but their transport answers are not driven by these
  tests (each handler maps it through its own error path).
