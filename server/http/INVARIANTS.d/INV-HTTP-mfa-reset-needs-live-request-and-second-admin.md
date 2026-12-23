- **INV-HTTP-mfa-reset-needs-live-request-and-second-admin** Another user's MFA is reset
  (factor, passkeys, enrolment flag, password hash, sessions, PATs) only by an approve that
  answered 200, and only of the target named by a stored request that is still pending and
  unexpired (an expiry equal to now counts as expired), approved by a human global admin with a
  second factor who is neither the requester nor the target, while the requester is still an
  active global admin and the target is still a local, active, non-admin account, with a TOTP
  code that is valid for the approver and was not accepted before (the password alone never
  authorises). A request row moves pending -> approved | cancelled once and never changes
  again, so an approval is single use; a cancelled or expired request never resets; at most one
  request per target is live. An id that is not a run of ASCII digits in 1..2^32-1 is refused
  and changes nothing; a state change comes only from a body whose first JSON value is an
  object. Every successful request, approval (approved + `mfa.reset` rows) and cancellation
  leaves its audit row, a refused approval of a decided, expired or self-requested request by
  an eligible approver leaves a DENIED `mfa.reset_approved` row, no `mfa.reset` row exists
  without an approval, and the one-time password is in no audit row. No operation answers 5xx
  on a healthy store; a list changes nothing and reports the effective status the clock implies.
  Why: the dual-control reset is the only online path around a user's second factor.
  Guard: `FuzzMFAResetStateMachine` (`mfa_reset_state_fuzz_test.go`,
  `mfa_reset_state_fuzz_oracle_test.go`, `scripts/fuzzing/targets.d/server-http-handlers__FuzzMFAResetStateMachine.conf`),
  with `TestMFAResetStateMachine_Control` (liveness and the refusal paths),
  `TestMFAResetStateMachine_RedProof` (fourteen defects wrapped around the real handlers, each
  caught, real wiring silent) and `TestMFAResetStateMachine_OracleSelftest` (hand-built
  observations: every approve clause, the audit clauses). Not covered: the route gate (server/authzdiff
  V5EXT8/9); a suspended admin requesting (the auth middleware stops them first); concurrent
  replicas and Postgres; notifications; the host command; tenant isolation (this data model has no
  tenant column). Bytes after the JSON object of a request or approve body are refused with 400
  (#5684, TestMFAResetStateMachine_TrailingDataRefused, INV-HTTP-mfa-reset-body-strict).
