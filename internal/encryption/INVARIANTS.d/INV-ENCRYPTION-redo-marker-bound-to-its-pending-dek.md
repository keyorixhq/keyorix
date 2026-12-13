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
  KEY-HYGIENE-1) cannot name its pending DEK, so the KEK decides (`settleUnboundRedoMarker`, run
  by `Initialize` once the KEK provider exists; until then file and marker stay as they are): a
  pending file that unwraps under the key directory's own KEK to another DEK than the active one
  is that release's crashed rotation and is promoted as for a matching hash (only a DEK rotation
  stages a new DEK; rotate-kek and migrate-provider stage the same DEK under another KEK); one
  holding the active DEK is removed; one that does not unwrap is another key change's and is
  renamed to `dek.key.unbound-pending-<UTC stamp>` (kept byte for byte), with a `SECURITY:` log
  line naming that path, and the marker is settled as for a hash mismatch. When the active DEK
  itself does not unwrap (a wrong passphrase), nothing is touched (KEY-HYGIENE-TAILS-1,
  REVFIX-5512-1).
  Guard:
  `rotation_marker_stale_pending_test.go:TestDEKRotation_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`,
  `:TestDEKRotation_MarkerWithMatchingPendingHashStillPromotes`,
  `rotation_marker_legacy_unbound_test.go:TestDEKRotation_LegacyMarkerWithoutHashNeverPromotes`,
  `:TestDEKRotation_LegacyMarkerWithoutPendingStillSettles`,
  `rotation_marker_legacy_own_rotation_test.go:TestDEKRotation_LegacyMarkerOwnCrashedRotationRecovers`,
  `:TestDEKRotation_LegacyMarkerPendingOfTheActiveDEKIsDiscarded`,
  `:TestDEKRotation_LegacyMarkerWrongPassphraseTouchesNothing`,
  `rotation_marker_stale_pending_postgres_test.go:TestDEKRotation_Postgres_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK`,
  `rotation_marker_legacy_unbound_postgres_test.go:TestDEKRotation_Postgres_LegacyMarkerWithoutHashNeverPromotes`,
  `rotation_marker_legacy_own_rotation_postgres_test.go:TestDEKRotation_Postgres_LegacyMarkerOwnCrashedRotationRecovers`
  (the last three pg-gated).
