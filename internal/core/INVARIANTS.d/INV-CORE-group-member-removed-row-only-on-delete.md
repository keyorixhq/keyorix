- **INV-CORE-group-member-removed-row-only-on-delete** `RemoveUserFromGroup` owes a
  `group.member_removed` row only when its transaction deletes a stored (user, group,
  project) membership. `storage.RemoveUserFromGroup` ignores `RowsAffected`, so after the
  guard fence the transaction reads the user's memberships (`groupMembershipAbsentOn`);
  a user who is not a member at that scope of a live group commits nothing, answers
  success and writes no row. A soft-deleted group's membership is still a stored row (a
  restore brings it back), so its removal keeps its row. Why: a repeated removal, or the
  removal of a user who was never a member, recorded a removal that deleted nothing
  (AUDIT-ROWS-TAILS-1). Guard: `group_member_removed_noop_row_test.go`
  (`TestRemoveUserFromGroup_NotAMember_NoRemovedRow`,
  `TestRemoveUserFromGroup_DeletedGroupMembership_StillRecorded`; SQLite and PostgreSQL).
  **Not covered**: the SCIM removals (`scim_groups.go`) write their own `scim.group_*`
  rows (INV-CORE-scim-group-row-follows-effective-change).
