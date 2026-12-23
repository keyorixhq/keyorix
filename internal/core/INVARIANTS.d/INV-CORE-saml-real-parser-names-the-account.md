- **INV-CORE-saml-real-parser-names-the-account** With the real SAML parser and real storage, a
  `CompleteSAML` session belongs to the account whose stored external id is exactly
  `sso:<provider>:<NameID>` (case-sensitive, no trimming), or, when the provider sets
  `TrustAssertedEmail`, to an account one of the asserted email-attribute values names under
  NFC + lowercase (`GetUserByEmail`'s fold) and which is not bound to another provider; a decoy
  attribute (another name, a subject-id attribute) never drives either route; the only write is
  the first-federation claim `sso:<provider>:<NameID>` of a never-federated account. An assertion
  whose email-named attributes carry two values that are different addresses under NFC +
  lowercase (across attributes or within one) mints no session on either route (#5674); spellings
  of one address stay accepted. Guard: `FuzzSAMLRealParserAccountLinking` (oracle red-proofed by
  `TestSAMLRealOracle_RedProof`, world pinned by `TestSAMLRealSeeds_Behaviour`), and
  `TestExtractAssertion_AmbiguousEmailRefused` (internal/saml). Not guarded: signature/time (internal/saml), Postgres collation,
  XML-invalid characters (cannot be encoded), OIDC.
