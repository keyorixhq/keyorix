- **INV-HTTP-mfa-state-changes-need-a-valid-current-factor** MFA factor state (the account's
  `mfa_enabled`, its TOTP secret row, its recovery-code rows), the step-up grants and tokens
  and the login session change, and a 2xx is answered, only for a request that authenticates
  (`DisableMFA`, `RegenerateRecoveryCodes`, `ActivateMFA`, `MFAStepUp`: the user context;
  `VerifyMFA`: a live single-use challenge) AND carries a proof of the ACCOUNT NAMED BY THAT
  AUTHENTICATION: a TOTP code of its own secret inside step +-1 and newer than the last accepted
  step, an unused recovery code in the `code` field only (single use, dead once the set is
  consumed, replaced or deleted), or, with a second factor enrolled, the password together with
  a live reauth-purpose grant. A body that is not one complete JSON object (cut short, wrong
  field type, non-object, or bytes after the object: `decodeStrictJSONBody`, #5649) is a 400 and
  changes nothing. Recovery codes are folded ASCII-only (`normalizeRecoveryCode`, #5650). A
  refused `VerifyMFA` answers byte-identically to an unknown challenge, also for a challenge whose
  account has since disabled MFA (#5651); 503 stays for a real store failure. `mfa_reset.go`'s
  request/approve handlers are not covered until they use the same helper. Why: #372 (a bearer token alone must not rewrite the account's second factor),
  #2894 (the answer must not say whether a code was right). Guard:
  `FuzzMFAStateChangeHostile` (`server/http/handlers`, an independent RFC 4226 model; red
  proofs `TestMFAStateChange_RedProof`, `TestMFAStateChange_RedProofRepairedBody`,
  `TestMFAStateChange_OracleSelftest`, anti-vacuity `TestMFAStateChange_Control`). Not covered:
  the router and session middleware, WebAuthn, the lockout policy, the FIPS refusal, the
  cross-replica consume race. No open Known entries; regression tests
  `TestMFAStateChange_TrailingDataRefused`, `..._TrailingDataRefusedEveryEndpoint`,
  `..._RecoveryUnicodeFoldRefused`, `..._VerifyAfterDisableIs401`, and
  `TestNormalizeRecoveryCode_ASCIIOnly` (`internal/core`).
