- **INV-CORE-password-change-ends-other-sessions-in-tx** A security-relevant account change
  ends the sessions and MFA step-up grants it invalidates in the SAME transaction as the
  change, never after the commit. Covered paths, each with its red/green test:
  `ChangePassword` deletes the other sessions (all but the caller's own, resolved before the
  change) with the new password hash (`applyNewPassword`,
  `password_change_session_revoke_fail_closed_test.go`); the setup/reset-link consume does the
  same in its own transaction (INV-CORE-setup-consume-all-or-nothing); `ActivateMFA` and
  `DisableMFA` (the caller's session kept), the first passkey (`FinishWebAuthnRegistration`)
  and the last one removed (`DeleteWebAuthnCredential`) delete the other sessions and every
  step-up grant with the factor change (`purgeSessionsAndStepUpGrantsInTx`,
  `mfa_factor_change_purge_fail_closed_test.go`,
  `webauthn_factor_change_purge_fail_closed_test.go`); SCIM `active=false`
  (`UpdateSCIMUser`) deletes the sessions and grants next to the PATs, and SCIM DELETE
  (`DeprovisionSCIMUser`) the grants next to the sessions and PATs
  (`deprovision_session_purge_in_tx_test.go`). On these paths a failed purge rolls the change
  back: the caller is told it failed (the retryable storage fault, 503 + Retry-After, on the
  MFA/WebAuthn routes; SCIM's storage-write answer, 500 with the account untouched so the IdP
  retries, #3494; ErrorStorageFailed for a password change) and the old state stays.
  `UpdateUser(IsActive=false)` is a revocation that is never blocked: its session, PAT and
  grant deletes run in savepoints of the deactivating transaction, each retried once, and a
  persistent failure is audited (`EventUserDeactivationCleanupFailed`) while the deactivation
  commits (`deprovision_session_purge_in_tx_test.go`, one-off faults; the persistent case:
  `TestUpdateUser_Deactivation_SucceedsDespiteSessionRevocationFailure`). What such a
  never-blocked cleanup leaves behind ends at the re-enable: `ReactivateUser` (any
  login-blocked to unblocked transition in `setAccountStateInTx`), `UpdateUser(IsActive=true)`,
  SCIM `active=true` and `RestoreUser` revoke every session, PAT and step-up grant the blocked
  account still holds in their own transaction (`sweepCredentialsOnReactivateInTx`; storage
  mints none for a blocked account, so all of it predates the block) and fail closed when they
  cannot (`reactivation_credential_sweep_test.go`). Only the auth-cache
  eviction runs after the commit (best-effort, the delete is the control). Why: R1.16
  (AUDIT-DISCLOSURE-NOV-1, PURGE-TX-NOV-1), same class as #4537: the purge ran after the commit
  and its failure was only logged, so a stolen session survived a change reported as
  successful, and a deactivation's leftover row authenticated again on reactivation (which
  revoked nothing; closed by the re-enable sweep, Andrei 2026-11-28). Guard: the tests above and
  `internal/core/guards/session_purge_in_tx_guard_test.go`
  (`TestSessionPurge_SecurityStateChangesPurgeInTheirTransaction`: every post-commit purge
  helper call carries an argued `// post-commit-purge:` marker, every listed path purges, and
  every re-enable path sweeps, inside its transaction). Not
  covered: the PAT revocation of `ChangePassword`, which stays post-commit and audited
  (`EventPasswordChangePATRevokeFailed`); `EndSetupSessionIfComplete`, whose purge is its own
  transaction with its owed `account.setup_completed` row (no state change rides on it, a
  survivor is setup-only; `TestEndSetupSession_AuditOutage_RowOwed`); the step-up grant purge
  of `setAccountState`'s login-blocking states, `DeleteUser` and `MigrateUserToMachine`,
  still post-commit and best-effort (a surviving grant
  is refused at use while the account is blocked, and swept at the re-enable); the recovery-code `DisableMFA` path answers
  a failed purge like any failed effect there (a generic "invalid code or password", counted).
