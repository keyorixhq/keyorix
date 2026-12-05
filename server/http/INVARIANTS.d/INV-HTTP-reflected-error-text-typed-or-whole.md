- **INV-HTTP-reflected-error-text-typed-or-whole** A handler sends an error's own text to the
  client (a `sendError` message, a SCIM `detail`, the SSO/SAML redirect fragment) only after it
  identified the error by `errors.Is` on a typed core/storage refusal, or by an exact comparison
  of the WHOLE `Error()` with a fixed core message (`safeSSOErrors`, `msgEmailDomainNotAllowed`),
  never because the text CONTAINS a phrase: core wraps lower-layer errors with `%w`, so an IdP
  token endpoint's error body, a SAML library's rejection or a driver error can contain any
  allowlisted phrase and was reflected verbatim (HANDLER-ERRTEXT-MATCH-1: the OIDC callback's
  "authorization-code exchange failed: %w", the schedule validator allowlist, and twelve
  handler branches of the same shape). Guard: per site a fault-injected test that a storage or
  upstream text carrying the phrase is not reflected
  (`TestCompleteSSO_ExchangeErrorWithSafePhraseIsSanitized`,
  `TestCompleteSAML_ParseErrorWithSafePhraseIsSanitized`,
  `TestSetSecretSchedule_StorageErrorWithSafePhraseIsSanitized`,
  `TestListGroupShares_StoragePermissionErrorIsNotReflected`,
  `TestSCIMCreateUser_StorageErrorNamingTheAllowlistIsNotReflected`,
  `TestUserDeactivateDelete_StorageErrorNamingLastAdminIsNotReflected`,
  `TestRemoveGroupMember_StorageErrorNamingLastMemberIsNotReflected`,
  `TestUpdateAnomalyConfig_StorageErrorNamingTheLimitIsNotReflected`,
  `TestApplyTemplate_StorageErrorNamingClassificationIsNotReflected`,
  `TestCreateProject_StorageErrorWithValidationPrefixIsNotReflected`,
  `TestCreateUpdateGroup_StorageErrorWithValidationPrefixIsNotReflected`,
  `TestCreatePAT_StorageErrorWithValidationPrefixIsNotReflected`,
  `TestCreateSecret_StorageErrorWithValidationPrefixIsNotReflected`,
  `TestRotateSecret_StorageErrorWithValidationPrefixIsNotReflected`),
  `TestSafeSSOErrors_AreWholeCoreMessages` (every SSO allowlist entry is a whole core literal),
  and the family ratchet `TestNoNewErrorTextClassification` (no new substring test over an
  error text in the handler family; report-only for its first day). Not covered: the 90 calls
  in `switch { case strings.Contains(msg, X): status = 4xx; default: msg = clientSafe(err) }`
  handlers, whose matched 4xx branch still sends `msg` (the raw text); they are on the
  ratchet's baseline (`testdata/errtext_match_baseline.tsv`) for the later sweeps, and
  `InitSystem`'s validation-prefix match (setup handler, owned elsewhere).
