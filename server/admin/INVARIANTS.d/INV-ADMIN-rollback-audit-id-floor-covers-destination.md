- **INV-ADMIN-rollback-audit-id-floor-covers-destination** An `admin restore --allow-rollback`
  override moves the restored `audit_events` id past the highest id that the archive, the host's
  witness, the anchors or the replaced destination database hold (`checkRollbackProtectionAnchored`,
  `overridden`). The destination's own `MAX(id)` counts even when a witness or anchor sets the
  reported gap, because no checkpoint needs to have certified those rows. The
  `admin.restore_rollback_override` event names that same head. Why: before #5426, a witness head
  below the destination's `MAX(id)` replaced it, so new rows reused ids of the replaced database and
  the event understated the head. Guard: `restore_rollback_destination_floor_test.go`
  (`TestCheckRollbackProtection_FloorIncludesDestinationAboveWitness`;
  `TestRollbackRestore_DestinationAboveWitness_NoIDReused`, SQLite, with its Postgres twin under
  `KEYORIX_TEST_PG_DSN`).
