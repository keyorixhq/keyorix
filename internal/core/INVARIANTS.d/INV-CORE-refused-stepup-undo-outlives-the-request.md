- **INV-CORE-refused-stepup-undo-outlives-the-request** The undo of a refused
  step-up write (`revokeUndeliveredStepUpGrant`, `revokeUndeliveredReauthGrant`,
  `clearUndeliveredStamp`, and the unresolved rows they write) runs on
  `undoContext`: the request's values without its cancellation, bounded by
  `refusedWriteUndoWait`. The undo follows an ambiguous commit, and a client that
  goes away between the commit and its acknowledgement is what cancels the
  request context, so a TOTP step-up or passkey re-authentication refused that
  way still leaves no grant and no stamp of that attempt. Why: on the request
  context the undo failed at its first statement and the refused step-up kept
  its grant and its stamp. Guard:
  `TestStepUpUndo_ClientGoneAfterCommitLeavesNoGrantOrStamp` and
  `TestStepUpUndo_ClientGoneAfterCommitFailedUndoIsAuditedUnresolved` (SQLite
  and PostgreSQL). **Not covered**: an undo that needs longer than
  `refusedWriteUndoWait` is cut off and audited unresolved; other
  compensations after an ambiguous commit in this package (the undelivered
  session's revocation, the membership activation revert, the invitation
  accept revert) still run on the request context.
