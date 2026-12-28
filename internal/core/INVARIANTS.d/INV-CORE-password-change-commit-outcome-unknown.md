- **INV-CORE-password-change-commit-outcome-unknown** A `ChangePassword` whose transaction
  asked to commit and then failed (`errAuditCommitUnacknowledged`) is never answered as a
  refusal ("storage failed", 400) or as a success the caller cannot rely on.
  `applyNewPassword` reads the stored hash back (`passwordHashLanded`): when it is the hash
  just written, the change is delivered (its held audit rows are forwarded once by
  `flushDeliveredAudit`, the post-commit steps run); otherwise it returns
  `commitOutcomeUnknown`, which `POST /auth/change-password` answers with the retryable 503
  of `sendStorageUnavailable` and whose text does not claim nothing changed, and no audit row
  is forwarded for a change not known to have committed. Why: CHANGEPW-OUTCOME-1 item 1.
  Guard: `TestChangePassword_CommitAckLost_UnconfirmedIs503`,
  `TestChangePassword_CommitAckLost_ConfirmedIsDelivered` (`internal/core`, SQLite),
  `TestChangePassword_CommitAckLost_503` (`server/http/handlers`); a commit that rolled back
  and one that landed, each followed by the retry, on SQLite and PostgreSQL:
  `TestChangePassword_CommitOutcomeUnknown_503ThenRetry_BothBackends` (`internal/core`); both
  503 bodies against openapi.yaml, then the retry:
  `TestChangePassword_503MatchesSpecAndRetryChangesOnce` (`server/http/handlers`). An unconfirmed outcome
  still revokes fail-closed (`revokeOnUnknownPasswordChange`, CHANGEPW-UNKNOWN-REVOKE-1): the
  other sessions listed in the transaction are evicted from the auth cache, and every PAT of
  the user is revoked with an owed `user.credentials_revoked` row and evicted, whether or not
  the change landed; a failed revocation is audited
  (`user.password_change_pat_revoke_failed`) and evicts the user's whole auth cache. Guard:
  `TestChangePassword_CommitOutcomeUnknown_RevokesPATsAndEvicts`,
  `TestChangePassword_CommitOutcomeUnknown_RevokeFailsIsLoudAndSweepsCache` (`internal/core`,
  SQLite and PostgreSQL).
