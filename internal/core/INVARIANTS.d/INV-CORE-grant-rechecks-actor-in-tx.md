- **INV-CORE-grant-rechecks-actor-in-tx** A permitting write that checked its human actor with
  `requireActorActive` before its transaction checks the actor again inside that transaction, on the
  actor's locked row (`requireActorActiveInTx` / `actorActiveFence`, ADR-139 Scope): a suspension,
  deactivation or delete committed between the read and the grant refuses the grant with
  `ErrPermissionDenied` and nothing of it commits. The re-check runs after the site's own locks, so
  the actor's row is taken last (on PostgreSQL a mutual cross-grant can deadlock; one side aborts,
  fail closed). Machine actors and actor 0 are not checked. Why: ACCOUNT-STATE-TAILS-1 (the
  pre-transaction read of #4159 left the window open; `ShareSecretWithGroup` and `RestoreUser` had
  no actor check at all). Guard: `internal/core/account_state_race_actor_grant_test.go`
  (`TestActorGrantRace_vs_SuspendActor`, one forced-order case per site on SQLite and PostgreSQL).
  **Not covered**: a new permitting write must add the re-check itself; no static guard finds a
  `requireActorActive` caller without it.
