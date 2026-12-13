- **INV-ENCRYPTION-redo-marker-bound-to-its-pending-dek** The DEK-rotation redo marker names the
  `dek.key.pending` its rotation staged by SHA-256 (`dekRotationMarkerValue`, written in the sweep
  transaction). `RecoverInterruptedRotation` promotes only a pending file with that hash; a
  pending file with another hash is another key change's (rotate-kek and migrate-provider stage
  `dek.key.pending` too, wrapped under a KEK the key directory does not have yet), and recovery
  discards it as it does with no marker (SQLite also clears the marker; PostgreSQL leaves it to
  `clearCompletedRotationMarker`). Before KEY-HYGIENE-1 a marker that outlived its rotation (a
  failed best-effort clear; on PostgreSQL kept by the recovery `openKeyWriter` runs in a
  directory without a pending DEK) made the next start promote that other file, and every later
  start failed to unwrap the DEK. A marker without a hash (written by a binary from before
  KEY-HYGIENE-1) never promotes: recovery renames a pending file it meets to
  `dek.key.unbound-pending-<UTC stamp>` (kept byte for byte, never deleted), logs a `SECURITY:`
  line naming that path and settles the marker as for a hash mismatch (KEY-HYGIENE-TAILS-1).
  Guard:
  `rotation_marker_stale_pending_test.go:TestDEKRotation_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`,
  `:TestDEKRotation_MarkerWithMatchingPendingHashStillPromotes`,
  `rotation_marker_legacy_unbound_test.go:TestDEKRotation_LegacyMarkerWithoutHashNeverPromotes`,
  `:TestDEKRotation_LegacyMarkerWithoutPendingStillSettles`,
  `rotation_marker_stale_pending_postgres_test.go:TestDEKRotation_Postgres_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`,
  `rotation_marker_legacy_unbound_postgres_test.go:TestDEKRotation_Postgres_LegacyMarkerWithoutHashNeverPromotes`
  (both pg-gated). **Not covered**: a crash during a rotation that an older binary started and
  this binary recovers (hashless marker, the pending file IS that rotation's DEK) is no longer
  finished automatically: on PostgreSQL the start refuses on the DEK epoch mismatch, on SQLite
  (no DEK epoch) it comes up and the rows fail to decrypt; either way the `SECURITY:` line names
  the moved-aside file to install by hand.
