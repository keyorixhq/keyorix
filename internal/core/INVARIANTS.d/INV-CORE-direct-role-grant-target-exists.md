- **INV-CORE-direct-role-grant-target-exists** `AssignUserRole` and `AssignUserRoleWithExpiry`
  (REST `POST /user-roles`, both forms, and every other caller of the two), every role-set
  replacement through `replaceUserRoleSet` (`SetUserRoles`, REST `PUT /users/{id}/roles`;
  `SetProjectMemberRole`, REST `PUT /projects/{id}/members/{userId}`) and `addProjectMember`
  (`AddProjectMember`, REST `POST /projects/{id}/members`, and membership activation) refuse a
  grant to a user id with no live user row (missing or soft-deleted), with the user-not-found
  refusal (`storage.ErrUserNotFound`, REST 404), and write no grant and no `role.assigned` row,
  whether or not a membership domain allowlist is configured. The granter ceiling is judged
  FIRST (`requireGrantTargetUser`, `replaceUserRoleSet`, `addProjectMember`), so an actor who
  may not grant the role gets the ceiling refusal for an absent and an existing target alike and
  learns nothing about which ids exist (OWNERSHIP-ORACLE-1). A fault reading the target is
  `ErrStorageReadUnavailable`, never "user not found". Why: `user_roles` has no foreign key and
  `lockUserRowsOn` ignores a missing row, so the grant used to commit, with its audit row, for
  nobody. For the two direct-grant methods the check also holds at commit, not only before the
  transaction (NOV-3 P03): `grantTargetExistsFence` row-locks the target (`LockUserForUpdate`) as
  the first statement of the grant's transaction and refuses the same way when the row is gone,
  so a `DeleteUser` (which locks and soft-deletes that row in its own transaction) committing
  after the early check leaves no grant. Guard: `TestAssignRole_AbsentTargetUser`
  (server/http/handlers), `TestSetUserRoles_MissingTargetIsNotFoundAndWritesNothing`,
  `TestProjectMemberGrants_MissingTargetIsNotFoundAndWritesNothing` and
  `TestDirectRoleGrant_TargetDeletedAfterCheck_WritesNothing_Postgres` (internal/core, pg-gated).
  **Not covered**: access-request approval was not checked here; `replaceUserRoleSet` and
  `addProjectMember` (so `AddProjectMember`, `SetUserRoles`, `SetProjectMemberRole` and
  membership activation) run the existence check before the grant's transaction only, so a user
  deleted between the check and the write can still receive the row there (`lockUserRowsOn`
  skips a missing user); how the gRPC `AssignRole` answers the new refusal was not checked here
  (ERRMAP-GRPC-NOV-3 owns the gRPC mapping).
