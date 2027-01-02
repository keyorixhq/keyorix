### Documentation
- **The OIDC SSO how-to now states what a suspended, never-linked account sees.** The SCIM
  offboarding note in `docs/howto-sso-oidc.md` quotes a real run (SQLite, loopback mock IdP):
  the sign-in lands on `#error=no Keyorix account matches this SSO identity`, the same text as
  an unknown address, with an `auth.sso_login_refused` audit row and nothing bound. It replaces
  the earlier remark that only the core tests covered this case.
