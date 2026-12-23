- **INV-CORE-webauthn-login-finish-mints-only-on-model** A session leaves
  `FinishWebAuthnLoginPending` / `FinishWebAuthnPasswordlessLoginPending` for user U only
  when the MFA challenge (login only) and the ceremony row of the matching type were issued by
  this server, were unused and unexpired and are consumed exactly once (the challenge is
  consumed first; a ceremony row is left unused when the challenge was refused; a passwordless
  finish consumes its row before the purpose check), the login's ceremony row and challenge
  name the same user, U is active and not blocked, the verified credential is one of U's
  enabled credentials, and its counter advanced (equal or lower, other than 0/0, is a clone:
  refused, credential disabled, counter unchanged). The stored counter changes only on a
  successful non-clone finish; a refused passwordless finish never names the account in its
  error text. Why: the glue between a verified assertion, the stored challenge and the session
  had no fuzzer; the byte-level parse, TPM attestation and throttle targets stop before it.
  Guard: `webauthn_login_finish_fuzz_test.go` `FuzzWebAuthnLoginFinish` (a transition model of
  the rows over a real SQLite store and a stub relying party) and `TestEWALiveness`; red
  proofs for each clause are listed in the target's PR notes (temporary mutations of
  `webauthn.go`).
  **Not covered**: the real relying party (signature, origin, user-presence and
  user-verification flags are the stub's contract: core never reads those flags); concurrency
  between replicas; lockout counters, the password-expiry gate and SSO-managed accounts
  (policy off in the harness); audit rows; the HTTP transport. The login path's `Purpose`
  check is shadowed by the user-id comparison (a passwordless row has user 0), so only
  passwordless finishes depend on the purpose check alone.
