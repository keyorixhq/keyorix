### Security
- **An SSO sign-in no longer binds to, or reveals, an account that may not sign in.** The
  first SSO sign-in whose verified email matches an account with no SSO identity bound that
  is suspended, deactivated (by SCIM or `is_active` false) or in another login-blocked state
  is now refused with "no Keyorix account matches this SSO identity", the same text an
  unknown address gets. It binds nothing and creates no account, and it writes one failed
  `auth.sso_login_refused` audit event (reason `account_not_active`) plus a `SECURITY:`
  server log line naming the account id and the provider. Before, the identity was bound to
  the account (`auth.sso_linked`) and the sign-in was then refused with the generic
  internal-error text. That left the identity bound to a suspended account and told the
  person at the IdP that the address belonged to an account. A suspension that commits
  between the lookup and the bind also rolls the bind back. An account that had already
  signed in through this IdP and was suspended later is still refused with the generic
  internal-error text. Guarded by `internal/core/sso_inactive_account_link_test.go` (SAML
  and OIDC) and the SAML and OIDC account-linking fuzz oracles.
