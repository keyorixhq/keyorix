# ADR-034: Multi-factor authentication (TOTP)

**Status:** Accepted
**Date:** 2026-06-12

## Context

Interactive human login used a password only. MFA was the one outstanding gap in
the authentication controls (the in-product 2FA panel was a placeholder), and
strong/multi-factor authentication is expected by NIS2 Art. 21(2)(j) and ENS
`op.acc.5/6` — directly relevant to the certification posture. We needed
per-user, opt-in second-factor authentication without disrupting the existing
session/RBAC machinery.

## Decision

Add **TOTP** (RFC 6238, `github.com/pquerna/otp`) as an opt-in second factor.

- **Enrolment is self-service.** `POST /auth/mfa/enroll` generates a secret and
  returns the `otpauth://` URI + base32 secret; `POST /auth/mfa/activate` confirms
  it with a code, enables MFA, and returns 10 single-use **recovery codes** (shown
  once). `POST /auth/mfa/disable` requires a current code or the password.
- **Two-step login via a short-lived pre-auth challenge.** When an MFA-enabled
  user passes the password step, `/auth/login` returns **no session** —
  `{mfa_required: true, mfa_challenge}`. `POST /auth/mfa/verify` consumes the
  single-use, 5-minute, hashed challenge, verifies the TOTP (or a recovery) code,
  and only then mints the session. Chosen over a "pending MFA" session flag so a
  `models.Session` always means *fully authenticated* — no half-authenticated
  session can ever reach secrets, and the auth middleware is untouched.
- **TOTP secret encrypted at rest.** The shared secret cannot be hashed (it is
  needed to compute the expected code), so it is stored **reversibly encrypted**
  via the server's initialised `encryption.Service` (KEK from
  `KEYORIX_MASTER_PASSWORD`), wired onto the core at startup
  (`SetAuthEncryptor`). **Corrected 2026-09-07**: this previously said
  "passthrough when encryption is disabled" — the actual behavior is a hard
  refusal, not a passthrough: `internal/core/mfa.go` refuses to begin TOTP
  enrollment at all when the encryptor is unavailable, proven by
  `TestBeginMFAEnrollment_RefusesWhenEncryptorDisabled`
  (`internal/core/mfa_test.go`). A TOTP secret is never written unencrypted.
  Recovery and challenge tokens are SHA-256 hashed, single-use.
- **Auditable.** `mfa.enrolled/activated/disabled/login_verified/recovery_used/
  failed` flow through the existing audit pipeline.
- **±1 time-step skew** for clock drift; the `/auth/mfa/verify` endpoint is rate
  limited.

## Consequences

- Human logins can require a second factor; the access-control story now satisfies
  the MFA expectation for the certification track (controls docs updated to
  Shipped).
- One TOTP code attempt per challenge: a wrong code burns the challenge and the
  user re-authenticates. This is the simplest secure behaviour for v1; allowing a
  few attempts per challenge (verify-without-consume + rate limit) is a tracked
  UX follow-up.
- TOTP applies to interactive human login only — PAT/machine-token/OIDC paths are
  unchanged (those are non-interactive credentials with their own lifecycle).

## Amendment 2026-12-24 (ADR-AMEND-1): enrolment and challenge lifecycle

As built on origin/main, 2026-12-24 (`internal/core/mfa.go`,
`internal/storage/store/local_mfa.go`).

- **A pending enrolment has no lifetime, and a new one replaces it.** The
  pending secret (`MFASecret` with `Activated` false) has no expiry field; it
  stays until it is activated or replaced. `BeginMFAEnrollment` overwrites a
  pending secret with a new one. Test:
  `TestBeginMFAEnrollment_StillSupersedesPendingSecret`
  (`internal/core/mfa_enroll_activated_secret_test.go`).
- **Enrolling while MFA is enabled is refused** with `ErrMFAAlreadyEnabled`
  ("disable it first to re-enrol"), also when an activation commits between the
  check and the write. Tests: `TestBeginMFAEnrollment_DoesNotReplaceActivatedSecret`
  (same file), `TestActivateMFA_EnrolledAccountRefused`
  (`internal/core/mfa_activate_enrolled_refused_test.go`).
- **The login challenge lives 5 minutes** (`mfaChallengeTTL`) and is single use:
  `ConsumeMFAChallenge` accepts only an unused challenge whose `expires_at` is
  in the future. No test found that pins the 5-minute value.
- **A second password step does not cancel an earlier challenge.**
  `CreateMFAChallenge` adds a new challenge and leaves earlier unused ones of
  the same user in place; each stays usable until it is used or expires. No test
  found.
- **Wrong codes count towards the lock.** A wrong TOTP or recovery code at the
  second step counts towards the per-account lockout like a wrong password, and
  the challenge is consumed before the code is checked, so a wrong code spends
  it (the Consequences bullet below still holds). Tests:
  `TestVerifyMFALogin_FailedCodesFeedAccountLockout`, `TestMFA_FullFlow`
  (`internal/core/mfa_test.go`).

## Deferred

WebAuthn / passkeys; per-project (vs deployment-wide) MFA policy;
trusted-device "remember this device"; multi-attempt-per-challenge UX.
