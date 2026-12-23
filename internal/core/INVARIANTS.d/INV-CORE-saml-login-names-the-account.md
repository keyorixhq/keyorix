- **INV-CORE-saml-login-names-the-account** `CompleteSAML` mints a session only for an active,
  login-unblocked account that the validated assertion names: the account whose stored
  external id is `sso:<this provider>:<subject>`, or, when the provider sets
  `TrustAssertedEmail`, the account whose email equals the asserted one and which is not bound
  to another provider's scoped identity; it consumes the RelayState's login state, refuses a
  state of another provider or past its `ExpiresAt`, and hands `ParseResponse` exactly the
  request ID stored with that state as the only acceptable InResponseTo. The only write on
  that path is the first-federation claim of a never-federated account, stamped with this
  provider's scope. Guard: `FuzzCompleteSAMLAccountLinking` (scripts/fuzzing/targets.d;
  oracle red-proofed by `TestSAMLLinkOracle_RedProof`, world pinned by
  `TestSAMLLinkSeeds_Behaviour`). Not guarded: the OIDC route into `resolveSSOUser`, replicas
  racing the claim (`concurrency_sso_user_link_postgres_test.go`), email fold equivalence
  (`FuzzDomainAllowlistAgreesWithFold`), auto-provisioning.
