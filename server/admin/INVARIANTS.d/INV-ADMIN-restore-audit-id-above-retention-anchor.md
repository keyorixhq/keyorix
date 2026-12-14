- **INV-ADMIN-restore-audit-id-above-retention-anchor** Every `admin restore` (with or without
  `--allow-rollback`) moves the restored `audit_events` id to at least the restored retention
  anchor's RowID-1 before the load commits, when that anchor is signed with the archive's
  checkpoint key (`restoredAuditIDFloor`,
  `server/admin/restore_audit_id_floor.go`; Postgres through `raisePostgresAuditIDFloor`, SQLite
  through `raiseSQLiteAuditIDFloor`, which refuses a table without AUTOINCREMENT). An unsigned or
  forged anchor moves nothing: only a signed one makes a verifier read a row below it as BROKEN,
  and a forged RowID near the top of the id space would leave no id for later audit writes. Why: an archive whose audit table a purge
  emptied (the purge committed, its own `system.audit_purge` event was never written) holds a
  restart anchor at #N and no row; the restored sequence started again at #1 and every later event
  sat below the anchor, BROKEN with nothing tampered (#5292). Guard:
  `server/admin/restore_audit_anchor_floor_test.go`
  (`TestAdminRestore_EmptiedAuditTableWithAnchor_FloorsSequence_SQLite`,
  `TestAdminRestore_EmptiedAuditTableWithAnchor_FloorsSequence_Postgres`),
  `server/admin/restore_audit_id_floor_anchor_test.go`
  (`TestRestoredAuditIDFloor_OnlyASignedAnchorMovesTheID`),
  `server/admin/restore_audit_id_floor_postgres_test.go`
  (`TestRaisePostgresAuditIDFloor_AnchorRowIDIsTheNextID`: next id is exactly the RowID, never backwards,
  no sequence refused).
