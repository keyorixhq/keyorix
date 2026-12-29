- **INV-CORE-refused-confirm-leaves-no-stamp** A TOTP step-up that confirms a
  second factor for the calling session (`/auth/mfa/stepup`) and is refused
  leaves the calling session as it was before the attempt. When the write that
  stamps `SecondFactor` fails or panics it may still have landed (a lost commit
  acknowledgement, a panic after the commit), so `clearUndeliveredStamp` clears
  the stamp again with a conditional update, owes
  `auth.undelivered_session_second_factor_cleared` from the clear's transaction
  (the trail never ends with `auth.session_second_factor_confirmed` for a refused
  attempt), and evicts the HTTP auth cache after the clear; a read or clear that
  fails or panics is logged and audited
  `auth.undelivered_session_second_factor_unresolved`. A session that already
  carried the stamp before the attempt (an earlier confirm, a login that
  verified a second factor) keeps it. Why: the stamp joined the step-up grant's
  transaction, and the grant's undo did not clear it, so a refused step-up left
  the session confirmed. Guard:
  `TestConfirmSecondFactor_RefusedStepUpWhoseWriteLandedLeavesNoStamp`,
  `TestConfirmSecondFactor_RefusedStepUpKeepsAnEarlierStamp` (calibration),
  `TestConfirmSecondFactor_FailedStampUndoIsAuditedUnresolved`, and
  `server/faultops/TestIOFaultStepUpCommitAckLost_RefusedStepUpLeavesNoStamp`.
  **Not covered**: a concurrent confirm of the same session that commits between
  this attempt's pre-read and its undo is cleared too (fail-closed: that session
  confirms again; the trail ends with the undo row, matching the state).
  Passkey re-authentication (`FinishWebAuthnReauthForSession`) has no undo yet:
  a write that lands and then fails keeps both its reauth grant and the stamp.
