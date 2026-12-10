- **INV-ENCRYPTION-redo-marker-bound-to-its-pending-dek** The DEK-rotation redo marker names the
  `dek.key.pending` its rotation staged by SHA-256 (`dekRotationMarkerValue`, written in the sweep
  transaction). `RecoverInterruptedRotation` promotes only a pending file with that hash; a
  pending file with another hash is another key change's (rotate-kek and migrate-provider stage
  `dek.key.pending` too, wrapped under a KEK the key directory does not have yet), and recovery
  discards it as it does with no marker (SQLite also clears the marker; PostgreSQL leaves it to
  `clearCompletedRotationMarker`). Before KEY-HYGIENE-1 a marker that outlived its rotation (a
  failed best-effort clear; on PostgreSQL kept by the recovery `openKeyWriter` runs in a
  directory without a pending DEK) made the next start promote that other file, and every later
  start failed to unwrap the DEK. A marker without a hash (written before this change) is
  promoted as before. Guard:
  `rotation_marker_stale_pending_test.go:TestDEKRotation_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`,
  `:TestDEKRotation_MarkerWithMatchingPendingHashStillPromotes`,
  `rotation_marker_stale_pending_postgres_test.go:TestDEKRotation_Postgres_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`
  (pg-gated). **Not covered**: a legacy marker without a hash left by a binary from before this
  change still promotes any pending file (it clears on the next start on the database's current
  DEK, or the next rotation).
