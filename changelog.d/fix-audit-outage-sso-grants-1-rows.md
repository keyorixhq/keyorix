### Security

- An SSO login (SAML or OIDC) that adds the user to a group mapped from the identity provider's assertion now records `group.member_added` in the same transaction as the membership. Previously the membership was written with no audit row. If the audit log refuses the row, the membership is not added and the login is refused with 503 `audit_unavailable` (FIX-AUDIT-OUTAGE-SSO-GRANTS-1).
- The first SSO login that links an identity provider account to an existing local account by its verified email now records a new `auth.sso_linked` event in the same transaction as the link. The event names the user and the provider, not the email address or the IdP subject. Previously the link was written with no audit row and on a best-effort basis. If the audit log refuses the row, the account stays unlinked and the login is refused with 503 `audit_unavailable`; the next login retries the link.

### Testing

- `TestSSOReconcile_GroupAddRowRefused_NoMembershipAndLoginRefused`, `TestSSOLink_ByVerifiedEmail_WritesOneLinkedRow` and `TestSSOLink_RowRefused_ExternalIDStaysEmpty` (SAML and OIDC on SQLite, SAML on PostgreSQL) cover the committed rows, an audit outage on each write, and the retry after it.
