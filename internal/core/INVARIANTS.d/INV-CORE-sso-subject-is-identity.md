- **INV-CORE-sso-subject-is-identity** An SSO login (`CompleteSSO`, `CompleteSAML`)
  enters an existing account only as its SSO owner: the recorded
  `users.sso_provider`/`sso_subject`, or on a row without them the legacy
  `sso:<provider>:<subject>` `external_id` (`ssoOwnerOf`); a SCIM `externalId` is never an
  owner. A verified email (OIDC `email_verified`, SAML `TrustAssertedEmail`) binds an
  account with no owner, local or SCIM-provisioned, once (`bindSSOOwner`; a SCIM account
  keeps its `externalId`); a subject-less SAML binding gains its first subject once. An
  account owned by another provider, or by another subject of the same provider, is
  refused: no session, no JIT fallback, the owner unchanged, an error whose `Error()` is
  exactly `SSOMsgNoAccountMatches` with `ErrSSOAccountBoundElsewhere` in its chain, and one
  failed `auth.sso_bound_elsewhere_refused` row naming the account id, the provider and
  the reason, never the email or a subject. Only an administrator's `UnlinkUserSSO`
  (users.write plus the admin-rank ceiling, one `auth.sso_unlinked` row in the same
  transaction) removes an owner, and it leaves an `sso:` `external_id` as the
  `sso::unlinked:<id>` marker (`ssoUnlinkedExternalID`; `ssoOwnerOf` reads it as no
  owner, no configured provider has the empty name it names), never empty: the account
  stays off local login and off reissue-one-time-password until it is bound again
  (`TestUnlinkUserSSO_AccountStaysOffLocalPaths`). A JIT account from an unverified email gets no email of
  record unless the provider sets `insecure_idp_administers_email` (D7).
  Why: F1, F2 and F6 of FABLE-INFOSEC-SSO-1 (decisions D1, D7): a SCIM account was
  entered by every trusted provider asserting its address, a bound account by any other
  subject of its provider asserting the same address, and an unverified JIT address
  squatted its real owner's.
  Guard: `sso_subject_binding_test.go`
  (`TestSSOBinding_SCIMAccountBindsOnceAndRefusesOtherProvider`,
  `TestSSOBinding_SameProviderOtherSubjectRefused`,
  `TestSSOBinding_SCIMAdminAccountIsNotBoundByEmail`,
  `TestSSOBinding_BoundAccountSignsInByOwner`, `TestSSOBinding_UnlinkThenRebind`,
  `TestSSOBinding_UnlinkLegacyBinding`, `TestSSOBinding_UnlinkHonoursRankCeiling`,
  `TestSSOBinding_SubjectlessSAMLBinding`, `TestSSOBinding_UnverifiedJITEmailIsNotStored_OIDC`,
  `TestSSOBinding_IdPAdministersEmailStoresUnverifiedJITEmail_OIDC`,
  `TestSSOBinding_UnverifiedJITEmailIsNotStored_SAML`; SAML and OIDC on SQLite, SAML on
  PostgreSQL), `sso_subject_binding_behaviour_test.go` (`TestSSOBindingBehaviour_*`, the
  same F1, F2 and F6 by effect only, red before the fix), the fuzz oracles of `FuzzCompleteSAMLAccountLinking`,
  `FuzzSAMLRealParserAccountLinking`, `FuzzCompleteSAMLFirstFederationClaimRace` and
  `FuzzCompleteSSOProvisionAndLinking`.
  **Not covered**: a deprovisioned (soft-deleted) account with the same owner or email
  does not stop a new JIT account (F5, D2; open); the first verified email match still
  decides who owns an unbound account; replicas below schema epoch 19 apply the old rule.
