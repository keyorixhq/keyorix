- **INV-CORE-activate-mfa-only-a-pending-secret** `ActivateMFA` activates only a PENDING TOTP
  secret. On an account with `MFAEnabled` set, or whose stored secret is already activated, it
  returns `ErrMFAAlreadyEnabled` and writes nothing: no recovery codes, no audit row, no purge.
  The activation code is never evaluated. The check comes after `requireReauth`, whose proof stays
  spent (consume-first), so that without a valid re-authentication the answer stays "invalid code
  or password" (refusal parity, [[INV-CORE-mfa-ops-refuse-inactive-actor]]). The concurrent case
  is closed in the write: `LocalStorage.ActivateMFASecret` matches only a row with
  `activated = false`, so of two activations racing on one pending secret only one commits a
  recovery-code set. Why: re-running activation on an enrolled account inserted a second
  recovery-code set beside the first; codes the user believed replaced stayed valid (found by
  `FuzzMFAStateChangeHostile`). Replacing codes is `RegenerateMFARecoveryCodes`' job, which
  deletes the old set first. Guard: `TestActivateMFA_EnrolledAccountRefused`, store
  `TestActivateMFASecret_OnlyOnce` (SQLite + Postgres), and `FuzzMFAStateChangeHostile`
  (activation on an enrolled account is never authorised in its model; red-proof mutants
  "activate on an enrolled account adds a recovery-code set" and "... skips the
  re-authentication"). Not verified: a cross-replica race test on two `*gorm.DB` connections.
