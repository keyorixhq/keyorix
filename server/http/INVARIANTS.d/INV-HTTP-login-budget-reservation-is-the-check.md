- **INV-HTTP-login-budget-reservation-is-the-check** Every handler that spends a per-address
  budget (the eight login-family endpoints and `admitCredentialCheck` on the login budget,
  `PasswordReset`, `BeginSSO` and `BeginSAML`) spends it through the reservation that is also the
  check: `admitLoginAttempt` (`core.AdmitLoginAttempt`), `AdmitPasswordResetAttempt` or
  `AdmitSSOBeginAttempt`, which insert first, count every other attempt of the address, and
  release and answer 429 when those have spent the budget. So at most the budget's limit of a
  simultaneous burst from one address (IPv4 address or IPv6 /64) reaches the credential check,
  and the stored attempts equal the admitted ones. A burst larger than what is left may be
  refused below the limit (the strict side); a burst within it is admitted in full. The
  `Is*RateLimited` check in front is only the cheap early refusal. Why: AUTH-BUDGET-EXACT-1
  (report F1: count-then-insert let 30 to 99 checks through per window). Guard:
  `TestLogin_ConcurrentBurst_AtMostTheBudgetOfCredentialChecks`,
  `TestPasswordResetAndSSOBegin_ConcurrentBurst_AtMostTheBudget` (SQLite and PostgreSQL through
  the storage factory), `TestLogin_ConcurrentBurst_RateLimitBoundsCredentialChecks`,
  `TestEveryAuthRoute_IsClassifiedAndBudgeted` (each budgeted route calls its Admit call) and
  `TestNoHandlerSpendsABudgetUnchecked` (no handler calls `ReserveLoginAttempt`,
  `RecordFailedLogin`, `RecordPasswordResetAttempt` or `RecordSSOBeginAttempt`); core:
  `TestBudgetAdmit_ConcurrentBurstAdmitsAtMostTheLimit`. Not covered: a call from outside this
  package, or through a func value.
