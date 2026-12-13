### Fixed
- **A DEK rotation's leftover redo marker no longer promotes another key change's pending DEK.**
  When the marker's best-effort clear after a completed `rotate` failed (or, on PostgreSQL, the
  recovery that `rotate-kek` and `migrate-provider` run first kept it), and a later `rotate-kek`
  or `migrate-provider` was interrupted after staging `dek.key.pending`, the next start promoted
  that file, which is wrapped under a KEK the key directory does not have: every later start
  failed with "failed to unwrap DEK". The marker now carries the SHA-256 of the pending DEK its
  rotation staged; recovery promotes only that file and discards another (the interrupted key
  change did not take effect; run it again), logging a `[WARN]`. A marker written by an older
  binary is handled as before.

### Testing
- `TestDEKRotation_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK` (`internal/encryption`,
  SQLite) and `TestDEKRotation_Postgres_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`
  (pg-gated) inject both faults (failed marker clear, then a crash of rotate-kek at two
  checkpoints or migrate-provider after staging) and require the next start to come up on the
  rotation's DEK with the rows readable; both fail before this change.
  `TestDEKRotation_MarkerWithMatchingPendingHashStillPromotes` keeps the recovery the marker
  exists for.
