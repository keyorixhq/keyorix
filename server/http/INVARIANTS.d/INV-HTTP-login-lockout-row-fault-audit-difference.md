- **INV-HTTP-login-lockout-row-fault-audit-difference** The one place a correct and a wrong
  password whose lockout-row access is faulted differ is the lockout bookkeeping in the audit
  log, and it is INTENDED. A fault is single-shot (the first `LockUserForUpdate` of the
  request), at threshold-1 failures. A wrong password's fault hits the failure count
  (`recordFailedLoginReporting`): the count falls back to the in-memory budget and
  `noteAuthBudgetFallback` writes `auth.rate_limit_error`; the stored row keeps its old counter
  and no `account.locked` is written, though the account is locked in memory. A correct
  password's fault hits the lock re-check (`recheckLoginLockFailClosed`), so the count that
  follows it (`recordFailedLogin`, a later `LockUserForUpdate`) is not faulted: it lands in the
  stored row, trips the lock there and audits `account.locked`, with no fallback notice. The
  response (the wrong-password 401), the `auth.login_error` record, the per-IP slot, the lack
  of a session and the attempt at which the account refuses the next login are identical for
  both, so a caller cannot tell them apart; only an admin reading the audit log sees
  `account.locked` against `auth.rate_limit_error`, and the notice is the more accurate record
  of where the count lives (memory, which a restart loses). Under a persistent outage both
  sides count in memory and write the notice. Making the audit identical would mean writing
  `account.locked` for a memory-only lock or the notice for a stored count, each a false
  statement about where the lock is held; no change is wanted. Why: LOCKOUT-FAULTOPS-1
  (leftover 2 of LOGIN-LOCK-PANIC-1). Guard: `server/faultops/login_lockout_row_fault_audit_difference_test.go`
  (`TestLoginLockoutRowFault_AuditDiffersOnlyByTheLockoutBookkeeping`: response, follow-up refusal,
  both audit sets, where the count is stored), and the `#lockout_on` registry rows of
  `REST POST /auth/login` (`TestLockoutOnRows_AcceptOnlyTheDecidedState`).
