- **INV-STORAGE-running-schema-floor** A running server stops when the schema compatibility
  floor rises above its epoch, not only at its next start (ADR-101 amendment 2026-12-26).
  `CheckRunningSchemaFloor` re-reads `schema_min_compatible_epoch` and returns a
  `*SchemaFloorRaisedError` when the floor is above `currentSchemaEpoch` or is corrupt (not an
  integer, or below 1: the start-up check refuses the same row). It returns a plain error when the
  read fails, and nil when there is no floor row or the floor is at or below the epoch. Only a
  `*SchemaFloorRaisedError` stops the server: `server/schema_floor_watch.go` runs the check every
  `storage.database.schema_floor_check_interval` (1s to 5m, default 10s; it cannot be turned off).
  A raised floor closes the channel that ends `server/main.go`'s `awaitShutdown`, the server
  shuts down gracefully and exits 1. A read failure is logged with a count and retried. Why: before
  INFOSEC-HA-FLOOR-1, an old replica kept serving after a newer one raised the floor, so each
  floor raise whose old writes could not be repaired needed its own database trigger. Guard:
  `internal/storage` `TestCheckRunningSchemaFloor_Cases`,
  `TestCheckRunningSchemaFloor_ReadFailureIsNotRaised`,
  `TestCheckRunningSchemaFloor_RaisedByRecordSchemaEpoch`,
  `TestCheckRunningSchemaFloor_Postgres_RaisedByAnotherReplica` (pg-gated, two connections);
  `server` `TestSchemaFloorWatch_*` (injected ticker: raise, corrupt, read failure and recovery,
  floor at or below the epoch, bounded read timeout),
  `TestSchemaFloorWatch_SQLite_RunningServerStopsWhenFloorRises` and
  `TestSchemaFloorWatch_Postgres_RunningServerStopsWhenFloorRises` (real binary: exit 1 within
  the interval, restart refused, floor equal to the epoch does not stop it),
  `TestAwaitShutdown_LostProcessLockEndsTheServer`. **Not covered**: the window between the
  raise and the shutdown (up to one interval, plus the read, plus the drain time). The per-case
  triggers stay for it, and scale-to-zero stays the advice for a raise where even one old write is
  unrecoverable. A newer `schema_epoch` with the floor unchanged is deliberately not a stop.
