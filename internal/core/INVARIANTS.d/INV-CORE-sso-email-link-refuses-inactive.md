- **INV-CORE-sso-email-link-refuses-inactive** The email binding in `resolveSSOUser`
  (`CompleteSSO`, `CompleteSAML`, and the race re-check in `provisionSSOUser`) never binds
  an IdP identity to an account with no SSO owner (local or SCIM-provisioned) that may not
  sign in: `is_active` false, or an `account_state` for which `AccountLoginBlocked` is true
  (suspended, deprovisioned, blank or unknown). The check runs before any write, and again
  inside the binding transaction after the compare-and-set (`bindSSOOwner` re-reads the
  row, so a suspension committed in between rolls the binding back). The login mints no
  session, leaves the SSO owner and `external_id` unchanged, writes no `auth.sso_linked`
  row, does not fall through to auto-provisioning, returns an error whose `Error()` is
  exactly the unknown-identity text (`SSOMsgNoAccountMatches`, listed in
  `server/http/handlers` safeSSOErrors) with `ErrSSOEmailLinkInactiveRefused` in its
  chain, and writes one failed `auth.sso_login_refused` row (reason `account_not_active`)
  and a `SECURITY:` log line naming the account id and the provider only. An account this
  provider already owns (by subject, or subject-less gaining a subject) keeps the
  account-state refusal ("account suspended"): the caller has already proved ownership, so
  the text reveals nothing about another person's account, and no owner column is written.
  Why: before SSO-SUSPENDED-LINK-1 the identity was bound first and the login refused
  afterwards with the generic internal-error text. That left the identity bound to a
  suspended account and told the person at the IdP that an account held the address,
  because an unknown address got a different text.
  Guard: `sso_inactive_account_link_test.go`
  (`TestSSOEmailLink_InactiveAccountRefusedAsUnknown`,
  `TestSSOEmailLink_SuspendedBetweenReadAndBindRefused`,
  `TestSSOEmailLink_AlreadyLinkedSuspendedKeepsItsRefusal`; SAML and OIDC on SQLite, SAML
  on PostgreSQL when `KEYORIX_TEST_PG_DSN` is set); the oracles of
  `FuzzCompleteSAMLAccountLinking` (`samlLinkVerdict`: no bind onto an account that may not
  sign in; the unowned one is refused with the unknown text and its audit row) and
  `FuzzCompleteSSOProvisionAndLinking` (`ssoProvVerdict`: no claim onto an account that may
  not sign in), with their planted-violation self-tests.
