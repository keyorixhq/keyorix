## SSO no longer links a local administrator by its email

Breaking for installs that relied on it. A first SSO sign-in whose verified email (OIDC
`email_verified`, SAML with `TrustAssertedEmail`) matches a local account that has never signed
in through SSO is now refused when that account holds an administrator-tier role at the global
scope (admin-bypass role, canonical admin role or a role with `roles.assign`, directly or through
a group). The sign-in page shows "no Keyorix account matches this SSO identity", nothing is
linked and no account is auto-provisioned; the audit log gets an `auth.sso_link_admin_refused`
event and the server log a `SECURITY:` line naming the account id and the provider.

Nothing changes for an account an SSO sign-in already linked before the upgrade, or for an
account without such a role. To let an administrator use SSO, give their IdP user a different
email, let it sign in as its own account (auto-provisioning or SCIM), and grant that account the
role in Keyorix; keep the local account as the break-glass. See
[known-limitations.md](../operator/known-limitations.md).
