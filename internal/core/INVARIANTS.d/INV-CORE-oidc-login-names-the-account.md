- **INV-CORE-oidc-login-names-the-account** `CompleteSSO` mints a session only for an active,
  login-unblocked account that the verified id_token names: the account whose stored external id
  is `sso:<this provider>:<sub>`, or, when the `email_verified` claim is true (JSON true or the
  string "true"), the account whose email equals the claim exactly and which is not bound to
  another provider's scoped identity, or the account it just provisioned; it consumes the stored
  login state once and refuses a state of another provider or past its `ExpiresAt`. An account is
  provisioned only with `auto_provision` on, a non-blank email the IdP did not mark unverified
  (an absent claim still provisions, nothing is there to take over) and, when the install sets a
  domain allowlist, an email whose single-`@` domain is on it; it is bound to the token's own
  email and scoped subject. Group and role reconciliation grants only a native group whose exact
  name the claim asserted and a role `group_role_map` maps from an asserted group, never an
  admin-conferring group or an admin-tier role. The only writes are those, the first-federation
  claim and the audit and session rows. Guard: `FuzzCompleteSSOProvisionAndLinking`
  (scripts/fuzzing/targets.d; oracle red-proofed by `TestSSOProvOracle_RedProof`, world pinned by
  `TestSSOProvSeeds_Behaviour`). Not guarded: the id_token checks themselves
  (`FuzzVerifyIDToken*`), removals during the reconcile and the last-admin guards, replicas racing
  the claim (`concurrency_sso_user_link_postgres_test.go`), email fold equivalence
  (`FuzzDomainAllowlistAgreesWithFold`), the real storage.
