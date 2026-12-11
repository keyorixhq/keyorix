### Fixed
- **`group.member_added` is written only for a membership that was added.** Adding a
  user to a group they already belong to at that scope (the admin API, or two SSO
  logins of the same user racing on group sync) used to write a second
  `group.member_added` row and count the group in the SSO reconcile's
  `+N native group memberships`, although nothing changed. The repeated add still
  succeeds; it now writes no row and is not counted (#5425).
