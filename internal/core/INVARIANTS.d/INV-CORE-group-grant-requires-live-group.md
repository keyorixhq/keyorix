- **INV-CORE-group-grant-requires-live-group** A group role grant, permanent
  (`AssignRoleToGroup`) or time-bound (`AssignGroupRoleWithExpiry`), is refused with
  `storage.ErrGroupNotFound` and writes no `group_roles` row and no audit row when the
  group id does not exist or names a soft-deleted group. The storage write does not check
  the group, so core must. The time-bound path checks under the `sodGrantLockKey("group", id)`
  lock, so a `RestoreGroup` in flight is waited for, not refused. Why: F-GRANT-1 — the
  time-bound path stored a grant for group id 987654, which a group later created or restored
  with that id would inherit. Guard: `TestAssignGroupRoleWithExpiry_RefusesMissingOrDeletedGroup`
  (`jit_group_grant_missing_group_test.go`, real SQLite, missing id + soft-deleted group +
  live-group control, rows read back). **Not covered**: the permanent path's check runs before
  the lock (a group deleted between the check and the write is not refused there).
