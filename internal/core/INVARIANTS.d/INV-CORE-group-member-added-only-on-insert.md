- **INV-CORE-group-member-added-only-on-insert** A `group.member_added` row is written only when
  the membership row was actually inserted. The admin `AddUserToGroup` and the SSO grant
  `addUserToGroupSSOGrant` (groups.go) write through `storage.AddUserToGroupIfAbsent`, which
  reports whether it inserted; an existing (user, group, project) membership leaves the audited
  transaction through `errGroupMembershipExisted` and is mapped back to success with no row, and
  `reconcileSSOGroupAdditions` (sso.go) counts it in neither `added` nor the reconcile event.
  Why: #5425 (two concurrent SSO logins of the same user each read a current set without the
  group, so both added it and both logged and counted the addition; a repeated admin add logged
  a membership change that did not happen). Not covered: the SCIM group paths (scim_groups.go)
  still call `AddUserToGroup`. Guard:
  `group_member_added_noop_test.go:TestGroupMemberAdded_ExistingMembershipWritesNoRow`.
