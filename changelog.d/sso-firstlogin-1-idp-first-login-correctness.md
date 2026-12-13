### Fixed
- **An SSO or SAML login no longer sends an IdP-credentialed account to a password reset.** With `password_policy.max_age_days` set, the OIDC and SAML login of a SCIM-provisioned account (bare externalId) or a JIT account (`sso:` scheme) used to move it to `password_reset_required`, because its stored password is a random, never-changed one; the resulting change-password-only session could not be cleared. The IdP login now skips the password-expiry gate for an account with an `external_id`. Every local login path (password, MFA, WebAuthn) still applies it, so a local password such an account holds still expires (#5325; INV-CORE-idp-login-password-expiry-exempt).
- **`scim.first_login_completed` records the login's client IP.** The row was written with an empty IP address; it now carries the same address as the login's `auth.sso_login` row (#5294).

### Documentation
- **The audited-SSO upgrade note covers a SCIM account's first login.** It now says that the first SSO or SAML login of a SCIM-provisioned account, which clears `pending_first_login` and writes `scim.first_login_completed`, is refused while the audit log is unavailable and applied by a later login (#5294).

### Testing
- **SCIM first-login suite covers SAML, CAS miss, audit outage and lockout.** The SQLite and PostgreSQL suite now also checks the CompleteSAML clear, a state that moved between the login's read and its conditional clear, the ADR-112 Amendment 9 refusal while the audit log is down (no state change without its row; the retry applies it), and a locked account.
