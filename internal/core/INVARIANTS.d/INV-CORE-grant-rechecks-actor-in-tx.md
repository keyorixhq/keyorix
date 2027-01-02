- **INV-CORE-grant-rechecks-actor-in-tx** A permitting write that checked its human actor with
  `requireActorActive` before its transaction checks the actor again inside that transaction, on the
  actor's locked row (`requireActorActiveInTx` / `actorActiveFence`, ADR-139 Scope): a suspension,
  deactivation or delete committed between the read and the grant refuses the grant with
  `ErrPermissionDenied` and nothing of it commits. The re-check runs after the site's own locks, so
  the actor's row is taken last (on PostgreSQL a mutual cross-grant can deadlock; one side aborts,
  fail closed). Machine actors and actor 0 are not checked. Why: ACCOUNT-STATE-TAILS-1 (the
  pre-transaction read of #4159 left the window open; `ShareSecretWithGroup` and `RestoreUser` had
  no actor check at all). Guard: `internal/core/account_state_race_actor_grant_test.go`
  (`TestActorGrantRace_vs_SuspendActor`, one forced-order case per site on SQLite and PostgreSQL);
  for the class, `internal/core/guards/actor_liveness_fence_registry_guard_test.go`
  (`TestActorLiveness_EveryPreReadIsFencedOrClassified`): every `requireActorActive` /
  `requireInviterActive` caller calls the re-check itself, delegates to a function that does, or is
  registered as restricting, no-grant or post-commit-checked with a reason. **Not covered**: whether
  a registered reason is true, and whether the re-check is in the same transaction as the write.
