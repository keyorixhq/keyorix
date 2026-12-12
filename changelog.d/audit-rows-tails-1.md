### Fixed
- **`group.member_added` is written only for a membership that was added.** Adding a
  user to a group they already belong to at that scope (the admin API, or two SSO
  logins of the same user racing on group sync) used to write a second
  `group.member_added` row and count the group in the SSO reconcile's
  `+N native group memberships`, although nothing changed. The repeated add still
  succeeds; it now writes no row and is not counted (#5425).
- **`group.member_removed` is written only for a membership that was removed.**
  Removing a user from a group they do not belong to at that scope (a repeated
  removal, or a user who was never a member) used to write a `group.member_removed`
  row although nothing was deleted. The removal still succeeds; it now writes no row.

### Documentation
- **SSO audit-outage refusal described as it is answered.** The upgrade note for
  audited SSO group joins and email links said such a login is refused with
  `503 audit_unavailable`; the OIDC callback and the SAML ACS answer a `302` redirect
  whose fragment carries the audit-unavailable sentence (#5425).
