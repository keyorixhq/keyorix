- **INV-CORE-sso-grant-and-link-audit-same-tx** An SSO login commits each group
  membership its reconcile adds (`reconcileSSOGroupAdditions` → `addUserToGroupSSOGrant`)
  together with its `group.member_added` row, and the first-federation link by verified
  email (`resolveSSOUser` → `bindSSOOwner` → `tx.SetUserSSOOwnerIfMatches`) together with one
  `auth.sso_linked` row, each in one `withAuditedMutation` transaction (ADR-112
  Amendment 9 rule 1: a widening fails closed). A refused row commits neither: the
  membership is not added and the step fails the reconcile, or the SSO owner and
  `external_id` stay unchanged and the login does not fall through to JIT; either way the login is refused
  with an error wrapping `ErrMutationAuditUnavailable` (rule 5; the OIDC callback and
  the SAML ACS answer it with a 302 whose fragment carries
  `MutationAuditUnavailableMessage`, never a 503). The link row names
  the user id and the provider, never the email address or the IdP subject. An
  already-linked identity writes no second link row. Why: the join was a bare
  `storage.AddUserToGroup` and the claim a bare best-effort write; both granted or bound
  access with no audit record (F-SSO-1, gaps G3/G4).
  Guard: `sso_reconcile_audit_rows_test.go`
  (`TestSSOReconcile_GroupAddRowRefused_NoMembershipAndLoginRefused`,
  `TestSSOLink_ByVerifiedEmail_WritesOneLinkedRow`,
  `TestSSOLink_RowRefused_ExternalIDStaysEmpty`; SAML and OIDC on SQLite, SAML on
  PostgreSQL), `guards` `TestResolveSSOUser_ClaimIsColumnScopedAndReReads` (the bind runs on the
  transaction handle). **Not covered**: the SSO join still runs no separation-of-duties
  check and no domain allowlist (unchanged; `docs/design/named-lock-overlap.md`).
