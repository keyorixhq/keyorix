- **INV-CORE-fenced-write-tx-conflict-is-retryable** A PostgreSQL transaction conflict (SQLSTATE
  40P01 deadlock_detected or 40001 serialization_failure) in a write that re-checks its actor
  (`actorActiveFence`, INV-CORE-grant-rechecks-actor-in-tx) comes back as the retryable
  `ErrStorageReadUnavailable` (`storageReadFault`, answered 503 + Retry-After / gRPC Unavailable),
  never as a plain error the transports answer 500, wherever it is raised: the fence chain's locks
  (`lockUserRowsOn`, `lockNamedKeysInTxOn`), a write, or the commit. Nothing of the aborted
  transaction commits, so the same request again is the answer; a bulk run over such writes
  (`ReassignOwnedSecrets`, `ResumeProjectSecrets`) stops and returns the fault instead of skipping
  the item. Why: ACCOUNT-STATE-TAILS-2 item 1 (two replicas racing a grant against a suspension at
  REPEATABLE READ or SERIALIZABLE got a 500, and the bulk reassignment answered success with the
  secret skipped). Guard: `internal/core/account_state_tx_conflict_test.go`
  (`TestActorGrant_TxConflictIsRetryable`, both SQLSTATEs injected at the first in-transaction lock
  and at the commit of the fenced transaction, for every site of `TestActorGrantRace_vs_SuspendActor`,
  on SQLite and PostgreSQL) and `internal/core/account_state_tx_conflict_postgres_test.go`
  (`TestSuspendVsGrant_TxConflictIsRetryable_TwoReplicasPostgres`, the real abort, pg-gated).
  **Not covered**: the second transaction of a split write (`rotateMachineToken`'s remainder, the
  revocation halves of a widening or role-set replacement), which keeps its own error shape; a new
  fenced site is held to this only if it is added to `actorGrantCases`.
