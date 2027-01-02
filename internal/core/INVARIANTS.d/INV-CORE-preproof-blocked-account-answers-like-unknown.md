- **INV-CORE-preproof-blocked-account-answers-like-unknown** Until the caller has proved a
  credential, an identifier naming a blocked account (suspended, deprovisioned,
  SCIM-deactivated, `is_active` false) is answered exactly like one naming no account: the
  same error text, the same KDF cost, the same caller-visible audit row, and the same effect
  (a self-service reset mints and mails nothing for either). Password login checks state only
  after the bcrypt compare; discoverable passkey login only after the assertion verifies;
  `RequestPasswordReset` refuses `!IsActive` as well as `AccountLoginBlocked` before it
  spawns the issue-and-deliver work. Every core-family function that resolves an account from
  a caller-supplied identifier (`GetUserByUsername`, `GetUserByEmail`, `GetUserByExternalID`,
  `GetUserBySSOOwner`, `ValidatePasskeyLogin`) is registered as pre-proof (naming the tests
  that show it, or the open PR fixing it) or after-proof (with the reason: admin session,
  SCIM bearer, consumed invitation token, operator CLI). After proof the text may differ.
  Why: ACCOUNT-ORACLE-SWEEP-1, the sibling sweep of SSO-SUSPENDED-LINK-1 (#6497); the reset
  gate missed `IsActive` and sent a deactivated account a reset link an unknown address would
  not get.
  Guard: `preproof_identity_registry_test.go` `TestEveryIdentityEntryPointIsClassifiedPreProofOrAfter`
  (rows in `preproof_identity_entry_<file>_test.go`; self-test
  `TestPreProofIdentityGuard_SeesUnclassifiedAndStale`),
  `TestPreProofPasswordLogin_BlockedAnswersLikeUnknown` (SQLite, PostgreSQL when
  `KEYORIX_TEST_PG_DSN` is set), `TestPreProofPasswordlessLogin_BlockedAnswersLikeUnknown`,
  `TestPreProofPasswordReset_BlockedAnswersLikeUnknown`.
  **Not covered**: an account resolved by a lookup outside that list (a numeric id, a token
  hash, a function value) is not scanned; token and id lookups are left out because the bearer
  secret is the proof. The HTTP rendering of each core answer is the handlers' (FIX-3277) and
  is not checked here. Existence (not state) differences an unauthenticated caller can see are
  out of scope: the accepted lockout-write asymmetry of
  INV-CORE-login-kdf-cost-is-existence-balanced, and the passwordless core error for an
  unknown handle, which the handler renders as the common failure text.
