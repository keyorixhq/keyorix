- **INV-CORE-session-second-factor-confirm-stamps-calling-session-only** A confirmed
  Keyorix-held factor (`VerifyMFAStepUpForSession` with a TOTP code,
  `FinishWebAuthnReauthForSession` with a passkey) sets `sessions.second_factor` on the
  CALLING session only, never on another session of the user, and never on an impersonation
  session, a setup-only session, a rotated session or another user's session: core refuses
  those before any code is evaluated (`ErrSessionCannotConfirmSecondFactor`, not counted),
  and `MarkSessionSecondFactor` itself matches only a live, non-impersonation, non-setup
  session of the caller. A recovery code and a caller without a session (PAT, machine) stamp
  nothing. The stamp, its `auth.session_second_factor_confirmed` row and the step-up grant
  commit in one audited transaction: a refused audit row or a stamp that matches no row rolls
  all three back and the attempt is denied post-verdict and counted. On success the session's
  HTTP auth-cache entry is cleared so the next request reads the stamp. Why: ADR-135 D2 — an
  SSO user can satisfy a project's `require_mfa` only by proving a factor Keyorix verifies,
  bound to one session; identity-provider MFA is not trusted.
  Guard: `session_second_factor_confirm_test.go` (file SQLite and Postgres),
  `server/http` `TestSSOSession_ConfirmSecondFactor_ProjectMFA` (403 → confirm → 200 at once,
  refresh keeps the stamp).
  **Not covered**: other replicas' auth caches keep the unstamped entry until their TTL
  (the stamp is only ever added, so a stale entry refuses, never over-admits).
