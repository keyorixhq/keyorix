### Security
- **An SSO sign-in no longer takes over a local administrator by asserting its email.** The
  first SSO sign-in whose verified email matches a never-federated local account that holds an
  administrator-tier role at the global scope (admin-bypass role, canonical admin role or a role
  with `roles.assign`, directly or through a group) is refused with "no Keyorix account matches
  this SSO identity", links nothing, creates no account, and writes one failed
  `auth.sso_link_admin_refused` audit event plus a `SECURITY:` server log line naming the
  account id and the provider. Before, anyone who could edit users at a trusted IdP could sign
  in as that administrator without the IdP signing key and without its local MFA. Accounts
  already linked by external id are unchanged. Guarded by
  `internal/core/sso_email_link_admin_refused_test.go` (SAML and OIDC). Upgrade note:
  section "SSO no longer links a local administrator by its email" in `docs/UPGRADING.md`.
