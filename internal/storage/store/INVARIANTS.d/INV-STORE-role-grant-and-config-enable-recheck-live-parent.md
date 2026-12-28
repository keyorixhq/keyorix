- **INV-STORE-role-grant-and-config-enable-recheck-live-parent** A role grant
  (`AssignRole`, `AssignRoleWithExpiry`, both through `assignUserRole`; `AssignRoleToGroup`,
  `AssignRoleToGroupWithExpiry`, both through `assignGroupRole`) never commits at a
  project or environment that does not exist or is soft-deleted, and
  `TransitionDynamicSecretConfigDisabled` never commits an ENABLE of a config whose project
  is soft-deleted. Both apply INV-STORE-21 inside their own transaction: the grant writes,
  then takes `lockLiveParent` on the scope's project (and environment, when set) and rolls
  back with `storage.ErrParentDeleted` when it is gone; the enable takes `lockLiveParent` on
  the project before its UPDATE (the cascade's lock order, so the two cannot deadlock on
  PostgreSQL) and refuses with the same sentinel. A DISABLE is never gated (the kill switch). A
  global grant (project 0) has no parent to check. Why: FABLE-INFOSEC-RACE-1 C13 and C1
  (decision D-3 (a)): the callers' liveness reads ran before the write transaction, so a
  `DeleteProject` that committed in between left a role grant, or an enabled config, that
  `RestoreProject` made live again with nobody deciding it after the restore. The group
  grant was added to this by REVIEW-6166 LOW-3 (it had a ledger exemption saying a grant at
  a deleted project is harmless because resolution skips it; a missing project id was
  accepted outright). Guard:
  `child_parent_liveness_registry_test.go`
  (`TestChildParentLiveness_EveryChildInsertLocksItsParent`, which covers `assignUserRole`
  and `assignGroupRole` now that their project and environment ledger rows are gone);
  `liveness_recheck_test.go`
  (`TestAssignRole_RefusesDeletedOrMissingScopeParent`,
  `TestAssignRoleToGroup_RefusesDeletedOrMissingScopeParent`,
  `TestAssignRole_RefusesSoftDeletedEnvironmentUnderLiveProject`,
  `TestTransitionDynamicSecretConfigDisabled_EnableRechecksProject`, SQLite and PostgreSQL
  when `KEYORIX_TEST_PG_DSN` is set); `internal/core`
  `TestLivenessRecheck_C13_ApproveAccessRequest_vs_DeleteProject`,
  `TestLivenessRecheck_C1_EnableConfig_vs_DeleteProject`. **Not covered**: the registry does
  not recognise the enable's `Select(...).Updates(c)` shape, so a second config-enable site
  without the re-check would not be flagged by it; only the per-site tests above guard it.
