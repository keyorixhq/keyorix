- **INV-CORE-group-member-added-row-only-on-insert** A `group.member_added` row is
  written only when its transaction actually inserted the (user, group, project)
  membership. `storage.AddUserToGroup` is idempotent (an existing membership is a silent
  no-op), so both audited join paths (`AddUserToGroup` and the SSO reconcile's
  `addUserToGroupSSOGrant`) read the user's memberships through the transaction after
  taking the user's row lock (`addUserToGroupIfAbsentOn`); an existing membership rolls
  the empty transaction back, answers success, writes no row, and the SSO reconcile does
  not count it in `+N` native group memberships. Why: two SSO logins of one user both
  read the user's groups before the lock and both recorded the add (#5425); a repeated
  admin add recorded a membership that already existed. Guard:
  `group_member_added_noop_row_test.go` (`TestSSOReconcile_AlreadyMember_NoSecondAddedRow`,
  `TestSSOReconcile_ConcurrentLoginsSameGroup_OneAddedRow`,
  `TestAddUserToGroup_AlreadyMember_NoSecondAddedRow`; SAML and OIDC on SQLite, SAML on
  PostgreSQL). **Not covered**: the SCIM membership writes (`scim_groups.go`) are a
  separate path with their own `scim.group_*` rows
  (INV-CORE-scim-group-row-follows-effective-change).
