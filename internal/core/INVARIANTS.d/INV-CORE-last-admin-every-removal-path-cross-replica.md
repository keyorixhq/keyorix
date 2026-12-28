- **INV-CORE-last-admin-every-removal-path-cross-replica** Every entry point that can remove a
  global admin route (INV-CORE-15) keeps the last one when two replicas, each with its own
  PostgreSQL pool, remove the install's last two admins at the same time: exactly one call
  commits, the other gets that path's last-admin refusal, and exactly one live global admin is
  left. Paths: `SuspendUser`, `UpdateUser` (deactivate), `DeleteUser`, `MigrateUserToMachine`,
  `UpdateSCIMUser` (active=false), `DeprovisionSCIMUser`, `RemoveUserRole` and `SetUserRoles`
  (global grant), `RemoveRoleFromGroup`, `DeleteGroup`, `RemoveUserFromGroup`, `PatchSCIMGroup`
  and `ReplaceSCIMGroup` (global admin group). Each path is raced 20 times on a fresh migrated
  database; a GORM sync point on each replica's connection parks it at its first write after
  the check, so a missing serialization shows as both replicas parked there, and the survivor
  count is plain SQL on a third connection, not core's guard code. Every function that takes
  `lastAdminGuardLockKey` is mapped to the paths that reach it, so a new lock site cannot land
  without a race. Why: the guard serializes through a PostgreSQL advisory lock plus a row-lock
  fence; a single-process test cannot tell either from a no-op (SCIM-LASTADMIN-PG-1).
  Guard: `internal/core` `TestLastAdmin_EveryRemovalPath_CrossReplicaPostgres` (PostgreSQL
  only), `TestLastAdmin_EveryLockSiteHasACrossReplicaPath`,
  `TestLastAdmin_EveryRemovalPath_Calibration_Postgres` (the same race with the named lock and
  the grant-row lock stripped by storage hooks must break the invariant for every path except
  `RemoveUserRole` and `SetUserRoles`, which serialize inside `RemoveGlobalAdminRoleGuarded`).
  Not covered: a last-admin removal that takes no `lastAdminGuardLockKey` at all is not found by
  the lock-site scan; project-scoped admin removal is not raced here (INV-CORE-17 and the
  project-admin guard tests). `RemoveRoleFromGroup`'s global refusal wraps no sentinel and is
  matched by its message.
