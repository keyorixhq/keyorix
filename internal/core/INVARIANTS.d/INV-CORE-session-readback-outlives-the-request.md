- **INV-CORE-session-readback-outlives-the-request** `sessionWriteLanded`, the
  read-back after a session write that returned an error (the login insert in
  `createSession` and `insertAuditedSession`, the refresh `RotateSession`, the
  setup-consume transaction in `setupConsumeLanded`), runs on `undoContext`, and
  a row it finds while the request context is already done is never delivered:
  `revokeUndeliveredSession` deletes it (`auth.undelivered_session_revoked`) and
  the caller keeps its error. With the client still there a landed row is
  delivered as before (INV-CORE-session-delivered-or-absent). Why: a client
  that went away is often the cause of the write error; on the request context
  the read-back failed at once, audited `auth.undelivered_session_unresolved`
  and left a live session nobody received. Guard:
  `TestSessionWriteLanded_ClientGoneLoginInsertLandedIsRevoked`,
  `TestSessionWriteLanded_ClientGoneRefreshRotationLandedIsRevoked`,
  `TestSessionWriteLanded_ClientGoneSetupConsumeLandedIsRevoked`,
  `TestSessionWriteLanded_ClientPresentLandedIsDelivered` (SQLite and
  PostgreSQL); end to end on every session-issuing op, `server/faultops`
  `TestCancelAfterEffect_SessionCommitsLeaveNoSession` and
  `TestCancelAfterEffect_RedOnPlantedReadBackRegression` (a read-back on the
  request context, planted, is reported on every op). **Not covered**: a request context that ends after the check and
  before the transport writes the token (the same window as a write that
  succeeded); `insertAuditedSession` is covered through the shared helper, not
  by its own lost-acknowledgement test; the setup-consume MFA-challenge
  read-back still runs on the request context (an undelivered challenge grants
  nothing: its token never left the server and the second factor is still
  required).
