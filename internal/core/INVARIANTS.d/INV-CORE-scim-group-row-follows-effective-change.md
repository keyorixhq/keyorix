- **INV-CORE-scim-group-row-follows-effective-change** A `scim.group_updated` row is
  written only for a SCIM PATCH or PUT whose transaction changed the group, and its
  `+N/-M members` counts what that transaction inserted and deleted, not the ids the
  request named. `storage.AddUserToGroup` and `storage.RemoveUserFromGroup` are
  idempotent and ignore `RowsAffected`, so `scimEffectiveMembership` reads each named
  user's live memberships through the transaction (after the group-admin guard fence)
  and the write loop and the row use its `added`/`removed`. An add of an existing
  member, a repeated id, and a removal of a non-member count as nothing; a request that
  changes nothing (and renames nothing) writes no row and answers success with the
  group as it is (a fail-closed widening request rolls its empty transaction back with
  `errSCIMGroupNoChange`; a pure removal writes nothing). A split request (a real
  removal plus an add or rename) writes its owed removal row and a second row only when
  the second commit inserts or renames. `scim.group_provisioned` counts an id named twice
  once. Why: the row said `+1` for an add of an existing member and recorded no-op
  PATCH/PUT requests as changes, the SCIM counterpart of the native rows fixed in
  AUDIT-ROWS-TAILS-1 (#5446). Guard: `scim_group_noop_row_test.go`
  (`TestSCIMGroupPatch_NoEffectiveChange_NoRow`,
  `TestSCIMGroupPatch_RowCountsEffectiveChanges`,
  `TestSCIMGroupPatch_SplitWithNoEffectiveAdd_OnlyRemovalRow`,
  `TestSCIMGroupReplace_NoEffectiveChange_NoRow`,
  `TestSCIMGroupProvision_DuplicateMemberIDCountedOnce`; SQLite and PostgreSQL).
  **Not covered**: a concurrent native `AddUserToGroup` of the same user (it takes the
  user's lock, not the group-admin guard fence) can insert between the read and the
  write, so the row may then count one insert the write did not make.
