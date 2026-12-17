- **INV-CORE-webauthn-registration-finish-stores-for-session-user-once** `FinishWebAuthnRegistration`
  stores at most one passkey per call, and only for the user holding the session, after
  `requireReauth` (password, plus an unconsumed re-auth-purpose step-up grant once the user has a second
  factor; an ambient login grant does not count) and from a `webauthn_sessions` row that is unexpired,
  unused, `register`-purpose and issued by Begin to that same user, whose challenge the attestation
  answered. The row is consumed after re-auth and before the attestation check (a wrong password or a
  missing grant leaves it usable; a rejected attestation spends it). A credential id is stored for nobody
  twice (the unique index, disabled rows included), another user's credentials, flag and grants are never
  touched, `ConsumeMFAStepUpGrant` spends every live re-auth grant, the first passkey purges the user's
  grants, and `BeginWebAuthnRegistration`'s exclusion list is the caller's own non-disabled ids. Why:
  the finish adds an account-takeover factor (#372). Guard: `FuzzFinishWebAuthnRegistration`
  (`internal/core/webauthn_registration_finish_fuzz_test.go`, model oracle after every op over two users on
  real SQLite) and `TestFinishWebAuthnRegistration_OracleRedProofs` (10 planted mutants: replay, ignored
  expiry, any-session, wrong owner, swallowed duplicate, clobbered other user, flag set for all, second
  factor invisible, list-all, ignored challenge). Not covered: real attestation verification, TOTP as the
  proof, lockout, concurrency/Postgres. The per-user cap and the name bound are
  `INV-CORE-webauthn-credential-cap-and-name-bound` (#5670, formerly Known `EWR1-NO-CREDENTIAL-CAP`).
