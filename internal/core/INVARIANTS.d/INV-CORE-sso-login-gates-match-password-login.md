- **INV-CORE-sso-login-gates-match-password-login** A federated (SAML) login is refused for exactly the
  account reasons password login refuses the same account for: `is_active` false, an account state
  other than active / pending_first_login / password_reset_required (blank, unknown, wrong-case fail
  closed; surrounding blanks are trimmed), and an active lockout (stored window or spent attempts);
  and it never changes `account_state`, except the documented exceptions: a SCIM-owned account's first
  IdP sign-in clears pending_first_login (#3655), the password max-age gate is skipped for an
  IdP-credentialed account (#5325), and no Keyorix second factor is asked after a federated login
  (internal/core/sso.go:8, ADR-112). Guard: `FuzzSSOLoginGatesMatchPasswordLogin`
  (`TestSSOGatesOracle_RedProof`; `TestSSOGatesCallSetMatches` pins that `CompleteSSO` and
  `CompleteSAML` call the same gate helpers). Note: account-state and lockout refusal each have a
  second layer (session creation re-check, `recheckLoginLockFailClosed`), so removing one gate alone
  is masked; the red proof removes both layers of the lockout gate. Not guarded: `CompleteSSO`
  outcomes, setup-only session flag, `security.require_mfa`, Postgres.
