- **INV-CORE-saml-real-parser-names-the-account** With the real SAML parser and real storage, a
  `CompleteSAML` session belongs to the account the SSO identity (provider, NameID) owns: its
  recorded `sso_provider`/`sso_subject`, else its legacy external id `sso:<provider>:<NameID>`
  (case-sensitive, no trimming; a bare SCIM external id names no owner). Or, when the provider
  sets `TrustAssertedEmail`, it belongs to an account that one of the asserted email-attribute
  values names under NFC + lowercase (`GetUserByEmail`'s fold), and only when that account had
  no SSO owner or this provider's subject-less one. That account is bound to (provider, NameID)
  in the same login, once (INFOSEC-SSO-BINDING-1). An account owned by another provider, or by
  another subject of this provider, is never entered. A decoy attribute (another name, a
  subject-id attribute) never drives either route. The only write is that bind: owner
  (provider, NameID), and external id `sso:<provider>:<NameID>` unless the account carries a
  bare SCIM external id, which stays. An assertion whose email-named attributes carry two values
  that are different addresses under NFC + lowercase (across attributes or within one) mints no
  session on either route (#5674); spellings of one address stay accepted. Guard:
  `FuzzSAMLRealParserAccountLinking` (oracle red-proofed by `TestSAMLRealOracle_RedProof`, world
  pinned by `TestSAMLRealSeeds_Behaviour`), and `TestExtractAssertion_AmbiguousEmailRefused`
  (internal/saml). Not guarded: signature/time (internal/saml), Postgres collation, XML-invalid
  characters (cannot be encoded), OIDC.
