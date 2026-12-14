- **INV-CORE-second-factor-lockout-status-same-for-right-and-wrong-code** The lockout status a
  refused second factor reports (`LoginLockoutStatusFor`: attempts left and the next lock's
  length, or the time left on a lock, with `Retry-After` at the handler) is computed from the
  user struct as the refusal left it, and every refusal on that path leaves the same struct for a
  right and a wrong code: a post-verdict fault counts a right code like a wrong one (#2894,
  #5098), and a lock a concurrent burst set after the user was read is copied onto the struct by
  `recheckLoginLockFailClosed` (right code) and by `recordFailedLogin` (wrong code, which finds
  the account already locked and writes nothing, #5424). A different status would tell a guesser
  that the code was right.
  Why: #5394, #5424.
  Guard: `server/http/handlers/mfa_code_not_accepted_counter_test.go`
  (`TestVerifyMFA_CodeNotAccepted_CorrectCodeDuringOutageIsIdentical`,
  `TestVerifyMFA_CodeNotAccepted_LockLandingMidVerifyIsIdentical`,
  `TestVerifyMFA_CodeNotAccepted_LockedAccountSaysWhenAndSetsRetryAfter`).
