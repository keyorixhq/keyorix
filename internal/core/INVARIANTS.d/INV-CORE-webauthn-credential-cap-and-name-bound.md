- **INV-CORE-webauthn-credential-cap-and-name-bound** An account stores at most
  `MaxWebAuthnCredentialsPerUser` (20) passkeys, disabled rows included, and a passkey name is
  at most `MaxWebAuthnCredentialNameRunes` (64) runes after trimming, refused and never
  truncated. `BeginWebAuthnRegistration` refuses a full account before the ceremony; `FinishWebAuthnRegistration`
  refuses an over-long name and a full account BEFORE re-auth and before the ceremony row is consumed
  (a refusal burns neither), and re-checks the count inside the insert transaction after
  `LockUserForUpdate` (the early read is only an optimisation and can be stale under a race).
  Deleting a passkey frees a slot. Refusals are the fixed sentinels `ErrWebAuthnCredentialLimit` (HTTP
  409) and `ErrWebAuthnCredentialNameTooLong` (400). Why: #5670 (EWR1-NO-CREDENTIAL-CAP; unbounded
  rows grew every Begin's excludeCredentials list). Guard: `webauthn_registration_finish_proof_test.go`
  (`TestFinishWebAuthnRegistration_CredentialCapAndFreedSlot`, `..._NameRule`,
  `..._CapHoldsInsideTheTransactionOnAStaleEarlyRead`) and `FuzzFinishWebAuthnRegistration`'s model;
  `server/http/handlers` `TestWriteWebAuthnErr_CredentialLimitAndNameLength`.
  **Not covered**: the cross-replica race itself (the serialisation is Postgres `SELECT ... FOR UPDATE`
  in `LockUserForUpdate`; no Postgres test of two concurrent registrations exists; on SQLite the
  transaction's own write lock is relied on and also untested); rows above the cap that predate it
  are kept, not pruned; the count includes disabled rows by design.
