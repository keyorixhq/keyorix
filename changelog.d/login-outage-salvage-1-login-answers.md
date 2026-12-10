### Security
- **The password-only login commits its session with its `auth.login` row.** `POST /auth/login`
  without a second factor now inserts the session and its `auth.login` audit row in one
  transaction, as the TOTP, recovery-code, passkey and SSO logins have since #4718. When the audit
  log refuses the row, no session exists and the answer is byte-for-byte a wrong password's,
  counted toward the lockout. The transport no longer writes a second
  `auth.login` row after delivery.
  **Risk:** with this, no new interactive login completes during an audit outage. Sessions
  opened before it keep working, but an operator with no open session cannot sign in until the
  audit log recovers; degraded break-glass (ADR-112 Amendment 6) needs a signed-in user.
- **A Connect read returns its value only once the read is recorded.**
  `POST /api/v1/connect/{name}/secret:read` and gRPC `ConnectService.ReadSecret` now fail with
  `503 audit_unavailable` (gRPC `Unavailable`) and no value when the audit log refuses the
  `connect.secret_read` row, as a native secret read already does. Before, the federated value
  was returned with no audit row.

### Changed
- **A refused second-factor code says how many attempts are left.** `POST /auth/mfa/verify`
  answers `401 Code not accepted.` (was `Invalid or expired code`), followed by the attempts left
  and the length of the lock they lead to, or, once locked, the time left with a `Retry-After`
  header. The wording is the same for a wrong code and for a correct one whose login could not
  be recorded. With `insecure_disable_login_lockout` there is no counter and no `Retry-After`.
  See `docs/upgrading.d/mfa-verify-code-not-accepted-counter.md`.

### Testing
- `TestVerifyMFA_CodeNotAccepted*`, `TestLogin_PasswordStepShowsNoCounter`,
  `TestLoginLockoutStatusFor`, `TestPasswordLogin_SessionCommitsWithItsLoginRow` (SQLite and
  PostgreSQL), `TestLogin_PasswordOnlyLoginRowRefusedIsIdenticalToAWrongPassword`,
  `TestLogin_PasswordOnlyLoginWritesOneLoginRow` and
  `TestPasswordLoginCreateSessionEffectThenError_RollsBackLikeTheError` (faultops: the
  `/auth/login` `CreateSession` effect-then-error tuple now rolls back like its error).
- `TestReadFederatedSecret_SuccessRowIsPartOfTheDisclosure` (SQLite and PostgreSQL),
  `TestConnectRead_AuditRowRefused_WithholdsTheValue` and
  `TestConnectRead_AuditUp_ReturnsTheValueWithOneRow`; the faultops sweep now drives
  `REST POST /api/v1/connect/{name}/secret:read` (`ops_connect_read_test.go`).
- `TestVerifyMFA_RecoveryRowRefusedIsIdenticalToAWrongCode`: the recovery-code leg of the #5098
  byte-identical answer (a correct recovery code whose `mfa.recovery_used` row is refused answers
  like a wrong code and leaves no session).
