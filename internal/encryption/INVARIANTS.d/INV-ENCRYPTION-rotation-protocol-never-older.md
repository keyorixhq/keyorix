- **INV-ENCRYPTION-rotation-protocol-never-older** `RotateDEKWithSweep` refuses, before it
  writes a key file or a row, when the database records a DEK rotation protocol
  (`system_metadata["dek.rotation_protocol"]`) newer than its own `dekRotationProtocol`, or one
  that does not parse. The record is only ever raised: by every server start, PostgreSQL and
  SQLite (`StartDEKEpochGuard`; on SQLite it records the marker and starts no watcher), and inside
  every rotation's sweep transaction. A recorded value that does not parse is refused at start
  and kept, never overwritten (#5295: SQLite cast it to 0 and the upsert replaced it;
  `rotation_protocol_non_integer_test.go`, SQLite and PostgreSQL, pg-gated). So once a database has
  been served by a binary with protocol N, an admin image with protocol < N that reads the
  marker cannot rotate it. Why: an N-1 admin image without the DEK epoch rotated and left
  `dek.epoch` naming the old DEK (DEK-ROTATE-SAFETY-1 item 3, DEK-EPOCH-N1-ROTATION). Guard:
  `rotation_protocol_test.go:TestRotateDEKWithSweep_RefusesNewerRecordedRotationProtocol`,
  `rotation_protocol_unit_test.go`, `sweep_verify_postgres_test.go:TestDEKEpoch_Postgres_StartRecordsRotationProtocol`
  (pg-gated), `rotation_protocol_sqlite_start_test.go:TestStartDEKEpochGuard_SQLiteRecordsRotationProtocol`,
  `server/sqlite_rotation_protocol_integration_test.go` (the real server binary on SQLite),
  `server/admin/encryption_audit_failclosed_test.go:TestRotateCommands_NewerRotationProtocol_RefusedBeforeAuditWrite`
  (the admin commands refuse before their audit-first write, #4720). **Not covered**: binaries that predate the marker (v0.96.x, protocol 1) never read
  it; for them the runbook rule "never rotate with an admin binary older than the servers"
  (docs/operator/key-rotation-runbook.md) is the only protection. Bump `dekRotationProtocol`
  with any rotation change an older binary would get wrong; a change to the swept tables
  (`sweptModels()`) always is one: `dekRotationSweptTables` pins each protocol's table list and
  `rotation_protocol_swept_tables_test.go:TestDEKRotationProtocol_SweptTablesPinned` fails when the
  current protocol's entry no longer matches (#5097: `tls_ca` was added to the sweep at protocol 2,
  so an N-1 rotate skipped it and wiped the DEK the private CA's issuer key was sealed under;
  `TestRotationProtocol_NewServerRecordRefusesN1Rotate`; protocol 4 added `acme_cache`, ADR-126
  PR-11, `TestRotationProtocol_NewServerRecordRefusesN1RotateWithoutACMECache`).
<!-- section: First-boot / cross-process coordination -->
