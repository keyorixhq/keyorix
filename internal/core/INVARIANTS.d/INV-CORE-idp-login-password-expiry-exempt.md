- **INV-CORE-idp-login-password-expiry-exempt** An IdP sign-in (`CompleteSSO`, `CompleteSAML`)
  never moves an `idpCredentialed` account (non-empty `external_id`: a bare SCIM externalId, or
  the `sso:` scheme of a JIT account or of a local account an SSO login claimed) to
  `password_reset_required` under `password_policy.max_age_days`: both callers go through
  `enforceIdPLoginPasswordExpiryGate` (sso.go), which skips the gate for such an account. The
  exemption is the IdP login's, not the account's: every local login path (password, MFA,
  WebAuthn) still calls `enforcePasswordExpiryGate` unchanged, so a local password that an
  IdP-linked account holds (a SCIM account given one, a break-glass administrator) still expires
  there, and an account with no `external_id` still meets the gate on the IdP path too. Why:
  #5325 (the stored password of a SCIM or JIT account is a random, discarded one, so the
  change-password-only session the gate leads to could never be cleared). Guard:
  `sso_password_expiry_idp_test.go:TestIdPLogin_PasswordExpiryDoesNotGateIdPCredentialedAccounts`
  (OIDC and SAML, SCIM and JIT; plus a local account and a SCIM account with a local password,
  both still gated on their password login).
