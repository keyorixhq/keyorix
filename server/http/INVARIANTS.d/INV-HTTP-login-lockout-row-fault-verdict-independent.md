- **INV-HTTP-login-lockout-row-fault-verdict-independent** With lockout enabled, a password
  login touches the account's lockout row after the password compare on both sides of the
  verdict: a correct password re-checks the lock (`recheckLoginLockFailClosed`), a wrong one
  counts the failure (`recordFailedLogin`), through the same `WithTransaction` and
  `LockUserForUpdate`. A storage fault there, returned OR panicking, must not depend on which
  side the request was on. Core recovers a panic in either call into an error wrapping
  `ErrLoginWritePanicked` (a failed count still falls back to the in-memory budget) and
  returns both as `ErrLoginPostVerdict` + `ErrLoginLockoutUnavailable`. `POST /auth/login`
  answers both with the wrong-password 401, keeps the per-IP slot (post-verdict, as
  INV-HTTP-login-panic-release-pre-verdict-only) and writes one `auth.login_error` record
  whose text names no verdict (`LogAuthLockoutUnavailable`). A panic that reached the Recovery
  middleware answered 500 to a correct password only, and `auth.login_error` against
  `auth.login_failed` told the two apart in the audit log. A panic BEFORE the compare keeps
  the generic Recovery 500 (no credential was checked) and is audited like its error
  (`LogAuthNotEvaluated` from `loginReleasingOnPanic`). Why: LOGIN-LOCK-PANIC-1
  (SESSION-FAULT-TRIAGE-1 Defect A). Guard:
  `server/faultops/login_lock_recheck_panic_test.go`
  (`TestLoginLockoutRowFault_AnswerDoesNotDependOnThePassword`: response, login audit types,
  slots, no session, both calls, both kinds) and `server/http/handlers`
  `login_lockout_row_fault_audit_test.go` (`TestLogin_LockoutRowFaultIsAuditedTheSameForBothPasswords`,
  `TestLogin_PreVerdictPanicIsAuditedAsNotEvaluated`) plus the `WithTransaction` and
  `LockUserForUpdate` panic rows of `TestLogin_PostVerdictFaultCostsTheSameAsAWrongPassword`
  (lockout counter at threshold-1).
