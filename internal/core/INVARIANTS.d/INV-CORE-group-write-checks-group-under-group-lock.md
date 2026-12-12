- **INV-CORE-group-write-checks-group-under-group-lock** A write that widens what a group
  confers (a role granted to the group: `AssignRoleToGroup`, `AssignGroupRoleWithExpiry`;
  a member added: `AddUserToGroup`, `addUserToGroupSSOGrant`, SCIM group PUT/PATCH) checks
  that the group is live under a named lock `DeleteGroup` also holds, so a delete either
  commits before the check, which then refuses with the group-not-found error, or waits
  until the write has committed. `DeleteGroup` takes `sodGrantLockKey("group", id)` as a
  named lock inside `withGroupProjectAdminGuardLocks`. A group grant re-reads the group
  through `tx` after its fence (`requireGroupLiveOn` in `grantGroupRoleAudited`; a pre-lock
  check stays only for the error order). A membership add relies on storage
  `AddUserToGroup`'s own group read on the same handle, run under the group named key
  (`withGroupJoinLocks`, `commitSCIMGroupSplitRemainder`) or under the last-admin guard
  lock `DeleteGroup` also takes (the unsplit SCIM writes). A check made before the lock, or
  under only the in-tx group key (a different Postgres advisory lock that a delete does not
  take), breaks this: the grant or membership is written for a soft-deleted group, and
  `RestoreGroup` (or a recreated id) brings it back.
  Why: GRANT-GROUP-LOCK-1 (F-GRANT-1 on the permanent path, left uncovered by
  FIX-AUTHZ-TAILS-1). On main a `DeleteGroup` committing while the grant or join waited for
  its lock left the grant (with its audit row) or the membership on the deleted group.
  Guard: `TestEveryGroupWriteChecksTheGroupUnderItsLock` (derived from the storage
  interface: every group writer is classified, and every widening call is checked for the
  lock and, for a grant, for the in-tx check after the fence);
  `TestAssignRoleToGroup_GroupDeletedWhileGrantWaitsForLock_IsRefused`,
  `TestGroupGrant_GroupDeletedInsideGrantTransaction_IsRefused`,
  `TestDeleteGroup_WaitsForTheGroupGrantKey`,
  `TestAddUserToGroup_GroupDeletedWhileJoinWaitsForLock_IsRefused`,
  `TestAddUserToGroupSSOGrant_GroupDeletedWhileJoinWaitsForLock_IsRefused`,
  `TestSCIMGroupSplitAdd_GroupDeletedWhileAddWaitsForLock_IsRefused` (two independent
  connections; SQLite always, Postgres when `KEYORIX_TEST_PG_DSN` is set).
  Not covered: with the named lock lost (the lock-loss overlap,
  docs/design/named-lock-overlap.md) `DeleteGroup`'s transaction takes no group key, so on
  Postgres READ COMMITTED a delete can still commit between the in-tx read and the insert;
  closing that needs the group key in the delete's fence. Removals and renames are not
  checked (a removal racing a delete leaves less, not more). Shares to a group are not
  group writes and are not covered.
<!-- section: Atomicity / transactions -->
