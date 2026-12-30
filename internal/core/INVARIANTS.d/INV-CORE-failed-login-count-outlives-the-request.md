- **INV-CORE-failed-login-count-outlives-the-request** `recordFailedLogin`
  writes the lockout count on a context detached from the request's
  cancellation and bounded by `failedLoginRecordWait`. The credential has
  already been evaluated when it runs, so a guesser who drops the connection
  after each wrong password (cancelling the request) is still counted in the
  users row, and MaxAttempts such guesses lock the account on every replica.
  Why: on the request context the write failed and the guess was counted only
  in this replica's in-memory fallback (auth_budget.go), which other replicas
  and a restart never see, and each guess wrote an auth-budget fallback row.
  Guard: `TestRecordFailedLogin_ClientGoneAfterEachGuessStillLocks` (SQLite and
  PostgreSQL). **Not covered**: a write slower than `failedLoginRecordWait`
  still falls back to the in-memory count; the per-IP login-attempt budget
  (ADR-040, the /64 relay key) is recorded by its callers and is unchanged.
