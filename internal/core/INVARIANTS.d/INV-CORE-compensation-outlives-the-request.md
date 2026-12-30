- **INV-CORE-compensation-outlives-the-request** The compensations that run
  after a write committed and the request then failed run on `undoContext`
  (the request's values without its cancellation, bounded by
  `refusedWriteUndoWait`): `revokeUndeliveredSession` (a session write that
  committed and then panicked), `revertFailedActivation` (a membership
  transition whose role grant or removal then failed),
  `revertInvitationAcceptGrants` and `abandonInvitationAccept` (an invitation
  accept that failed or lost the race after its account and grants committed,
  including the race path's account removal). A client that goes away after
  the commit, often the very cause of the failure, therefore cannot leave a
  live undelivered session, a membership row that disagrees with its role
  grant, or an account holding the invitation's grants. Why: on the request
  context each compensation failed at its first statement. Guard:
  `TestCompensation_ClientGoneAfterSessionCommitStillRevokesTheSession`,
  `TestCompensation_ClientGoneAfterMembershipCommitStillReverts`,
  `TestCompensation_ClientGoneAfterInvitationGrantStillAbandonsTheAccept`,
  `TestCompensation_ClientGoneOnAcceptRaceStillRevertsTheGrants` (SQLite and
  PostgreSQL). **Not covered**: a compensation that needs longer than
  `refusedWriteUndoWait` is cut off and reported as it would be on any other
  failure (MANUAL CLEANUP audit rows); `sessionWriteLanded`, which reads back a
  session write that returned an error, still runs on the request context.
