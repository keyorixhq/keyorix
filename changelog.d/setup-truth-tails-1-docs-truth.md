### Documentation

- The SCIM and SSO account threat model (`docs/security/threat-models/scim-and-sso-accounts.md`, row SSO-1) now states that the email link of a suspended, SCIM-deactivated or login-blocked account is answered with the unknown-identity text, binds nothing and is audited as `auth.sso_login_refused` (reason `account_not_active`).
