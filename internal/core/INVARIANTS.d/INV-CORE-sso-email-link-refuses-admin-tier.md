- **INV-CORE-sso-email-link-refuses-admin-tier** The first-federation email claim in
  `resolveSSOUser` (`CompleteSSO`, `CompleteSAML`, and the race re-check in
  `provisionSSOUser`) never binds an IdP identity to a never-federated account that holds,
  at the global scope and directly or through a group, a role that
  `idpAutoGrantEscalationVerdict` calls an escalation (admin-bypass flag, canonical admin
  role name, or `roles.assign`): the same predicate the SSO GroupRoleMap reconcile, the SSO
  group membership and the SCIM group membership refusals use. The login mints no session,
  leaves `external_id` empty, does not fall through to auto-provisioning, returns an error
  whose `Error()` is exactly the unknown-identity text (`SSOMsgNoAccountMatches`, listed in
  `server/http/handlers` safeSSOErrors) with `ErrSSOEmailLinkAdminRefused` in its chain,
  and writes one failed `auth.sso_link_admin_refused` row and a `SECURITY:` log line naming
  the account id and the provider only. A role lookup failure refuses the same way (fail
  closed). An account already bound to this provider's external id is not re-checked.
  Why: an IdP user administrator could otherwise become a local global administrator, and
  skip its local MFA, by asserting its email (chain C-1, decision D-1 of
  FABLE-INFOSEC-REDTEAM-1).
  Guard: `sso_email_link_admin_refused_test.go`
  (`TestSSOEmailLink_LocalGlobalAdminRefused`, `TestSSOEmailLink_GroupInheritedAdminRefused`,
  `TestSSOEmailLink_RolesAssignHolderRefused`, `TestSSOEmailLink_CaseVariantOfAdminEmailRefused`,
  `TestSSOEmailLink_RoleLookupFailureFailsClosed`; negatives
  `TestSSOEmailLink_NonAdminStillLinks`, `TestSSOEmailLink_AlreadyLinkedAdminStillSignsIn`;
  SAML and OIDC on SQLite, SAML on PostgreSQL), `TestSSOEmailLink_RefusalWrapsSentinel`.
  **Not covered**: project-scoped admin roles; a SCIM account (bare `externalId`) matched by
  email is returned as before (the IdP already owns it); a role granted after the link.
