### Security
- **A transaction conflict in a fenced permitting write is now retryable.** On PostgreSQL, a deadlock
  (40P01) or serialization failure (40001) in a write that re-checks the acting account inside its
  transaction (ADR-139) came back as a 500, and the bulk secret owner reassignment skipped the affected
  secret and reported success. It now answers 503 with Retry-After (gRPC Unavailable), nothing of the
  aborted transaction commits, and the bulk reassignment stops and returns the error. Guarded by
  `TestActorGrant_TxConflictIsRetryable` and `TestSuspendVsGrant_TxConflictIsRetryable_TwoReplicasPostgres`.
- **Lifting a secret's suspension re-checks the acting account.** `ResumeSecret` had no check of its
  actor, and the project-wide resume checked it only before it started, so an administrator suspended
  mid-request could still restore value reads on a suspended secret. The resume now re-checks the actor
  on its locked row inside the transaction, and the project-wide resume stops at the first refusal and
  returns it instead of a count. Guarded by `internal/core/account_state_race_resume_secret_test.go`.

### Testing
- **Deferred grants are pinned to the grant-time actor check.** New race tests show that an invitation
  accept and a membership activation refuse the grant when the inviter or the activating actor is
  suspended after the last pre-transaction read, on SQLite and PostgreSQL, and that activating a
  suspended invitee's membership grants the role without reinstating the account
  (`internal/core/account_state_race_deferred_grant_test.go`).
