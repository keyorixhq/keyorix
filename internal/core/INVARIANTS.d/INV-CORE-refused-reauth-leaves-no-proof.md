- **INV-CORE-refused-reauth-leaves-no-proof** A passkey re-authentication
  (`FinishWebAuthnReauthForSession`) that is refused after the assertion
  verified leaves no reauth grant and no session stamp of that attempt. When
  the write of the grant, its `mfa.reauth_verified` row and the stamp fails or
  panics it may still have landed (a lost commit acknowledgement, a panic after
  the commit), so `createReauthGrant` turns a panic into the same refusal as
  the error, and then `revokeUndeliveredReauthGrant` consumes this attempt's
  grant (`ConsumeUndeliveredMFAStepUpGrants`, pinned to
  `MFAStepUpPurposeReauth`: the grant ID the store assigned at the insert, or,
  if none came back, a live reauth grant created after the write started) and
  owes `mfa.undelivered_stepup_grant_revoked` (description `purpose=reauth`),
  and `clearUndeliveredStamp` clears the stamp with
  `auth.undelivered_session_second_factor_cleared` and evicts the auth cache. A
  check or consume that fails or panics is logged and audited
  `mfa.undelivered_stepup_grant_unresolved` (or the stamp's `_unresolved`). A
  live reauth grant from an earlier, delivered re-authentication and a stamp
  the session carried before the attempt survive. Why: the path had no undo,
  so a refused re-authentication whose write landed kept a reauth proof that
  `requireReauth` accepts for the next sensitive action, and kept the session
  confirmed. Guard:
  `TestFinishWebAuthnReauth_RefusedReauthWhoseWriteLandedLeavesNoGrantOrStamp`,
  `TestFinishWebAuthnReauth_RefusedReauthKeepsEarlierGrantAndStamp`
  (calibration), `TestFinishWebAuthnReauth_FailedGrantUndoIsAuditedUnresolved`,
  `TestConsumeUndeliveredMFAStepUpGrants_OnlyTheRefusedWritesGrants`, and
  `server/faultops/TestConsumeFirst_ReauthGrantEffectThenError_LeavesNoGrantOrStamp`
  (with its calibration). **Not covered**: when no grant ID came back, a grant
  of a concurrent re-authentication of the same user that committed after this
  write started is consumed too, and a concurrent confirm of the same session
  is cleared too (both fail-closed: that user re-authenticates again).
