- **INV-CORE-scim-group-members-ownership-gated** SCIM group writes and reads act only on
  the members SCIM manages (`scimOwned` / `IsSCIMManaged`), in any group. A removal (PATCH
  `remove`, a PUT or PATCH `replace members` that leaves an account out) never removes a
  native or SSO-claimed member: `PatchSCIMGroup` keeps only ids of live SCIM-owned accounts
  (`scimRemovableMembers`; an unresolved id, which may be a soft-deleted native account, is
  dropped too) and `ReplaceSCIMGroup`
  keeps every unmanaged current member. Naming such a member in a member set is refused
  with the add path's class-based `invalidValue` error, byte-identical to naming a missing
  id. Every group response (`toSCIMGroup`: list, get and write responses) renders only
  SCIM-managed members, so a group with a native member reads exactly like the same group
  without it. The last-admin guards (`scimRemovalsGuard`, `deleteGroupGuarded`, SCIM-5)
  still run for the SCIM-managed members a request removes. Why: #5370 (a SCIM token could
  strip native administrators out of any group) and #5363 (group reads exposed every
  native member's id and email). Guard: `server/http/handlers/scim_ownership_matrix_test.go`
  `TestSCIM_OwnershipMatrix` rows `groupPatchRemoveMember`, `groupReplaceDropsMember`,
  `groupReplaceKeepsMemberRendersIt`, `groupPatchReplaceKeepsMemberRendersIt`,
  `groupGetRendersMember`, `groupListRendersMember` (every account kind, member of a
  natively created group); `scim_group_member_ownership_test.go`
  (`TestSCIMGroupOwnershipHTTP_*`, the three user/group cases over HTTP);
  `internal/core/scim_group_member_ownership_test.go` (SQLite and Postgres, including
  `TestSCIMGroupRemoval_LastAdminGuardStillRunsForSCIMMembers`). Not covered: group-level
  ownership (rename, delete, listing native groups, adding a SCIM account to a native
  group), see INV-CORE-scim-ownership-excludes-sso-namespace.
