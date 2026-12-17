### Fixed
- **`POST /auth/mfa/verify` no longer answers 503 when the account's TOTP secret is pending.** A login challenge for an account that disabled MFA and began a new enrolment (or a WebAuthn-only account with an abandoned enrolment) is now refused with the same 401 "Code not accepted" as a wrong code, counted and audited as `mfa.failed`, not as a storage error.
