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
  `TestChangePassword_503MatchesSpecAndRetryChangesOnce` (`server/http/handlers`). Not covered: on an
  unconfirmed outcome that did land, the post-commit PAT revocation and auth-cache eviction
  do not run in that request (as before this fix).
