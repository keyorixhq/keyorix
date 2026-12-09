- **INV-CORE-direct-role-grant-target-exists** `AssignUserRole` and `AssignUserRoleWithExpiry`
  (REST `POST /user-roles`, both forms, and every other caller of the two) refuse a grant to a
  user id with no user row, with the user-not-found refusal (`storage.ErrUserNotFound`, REST 404),
  and write no grant and no `role.assigned` row. The granter ceiling is judged FIRST
  (`requireGrantTargetUser`), so an actor who may not grant the role gets the ceiling refusal for
  an absent and an existing target alike and learns nothing about which ids exist
  (OWNERSHIP-ORACLE-1). A fault reading the target is `ErrStorageReadUnavailable`, never "user not
  found". Why: `user_roles` has no foreign key, so the grant used to commit, with its audit row,
  for nobody. The check holds at commit, not only before the transaction (NOV-3 P03):
  `grantTargetExistsFence` row-locks the target (`LockUserForUpdate`) as the first statement of
  the grant's transaction and refuses the same way when the row is gone, so a `DeleteUser` (which
  locks and soft-deletes that row in its own transaction) committing after the early check leaves
  no grant. Guard: `TestAssignRole_AbsentTargetUser` (server/http/handlers) and
  `TestDirectRoleGrant_TargetDeletedAfterCheck_WritesNothing_Postgres` (internal/core, pg-gated).
  **Not covered**: the paths that reach `assignUserRole` without going through the two public
  methods (`AddProjectMember`, membership activation, access-request approval) do not read the
  target and were not changed; `SetUserRoles` checks the target before its transaction only
  (OCT-2 P03), so a delete committing between that check and `replaceUserRoleSet`'s
  `lockUserRowsOn` (which skips a missing user) can still leave the replaced set on a deleted
  user; how the gRPC `AssignRole` answers the new refusal was not checked here
  (ERRMAP-GRPC-NOV-3 owns the gRPC mapping).
