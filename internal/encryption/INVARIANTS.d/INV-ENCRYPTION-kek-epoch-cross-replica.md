- **INV-ENCRYPTION-kek-epoch-cross-replica** No server starts under a KEK other than the one the
  database moved to at its last key change. The database records its KEK as the KEK epoch
  (`system_metadata["kek.epoch"]`, `kek_epoch.go`: HKDF-SHA256 of the KEK under the info label
  `keyorix-kek-epoch-v1`, a public fingerprint, never key material); `StartDEKEpochGuard` refuses
  with `ErrKEKEpochMismatch` unless the epoch is this server's (SQLite and PostgreSQL), seeding an
  absent epoch without refusing (first boot, upgrade); `rotate-kek` and `migrate-provider` record
  the new epoch as `kek.epoch.next` before any key file is written (refusing a host whose KEK is
  neither row) and swap it into `kek.epoch` once the new key files are committed and verified; a
  server holding the KEK `kek.epoch.next` names completes an interrupted swap at start. Every key
  writer (`openKeyWriter`: rotate, upgrade-aad, rotate-kek, migrate-provider; `openAuthKeyWriter`:
  auth-encryption rotate, migrate) and `admin backup` run the read-only `CheckKEKEpoch` (the same
  acceptance rule) before they write anything, and `Service.RotateDEKWithSweep` runs it itself
  before it stages a DEK, so a stale-KEK host cannot move the DEK through any caller or take an
  archive no server can start on. On
  PostgreSQL the DEK epoch watcher reads it too and fences `Encrypt*` (`ErrDEKWriteFenced`) when it
  moves away from this server's KEK. Why: #4992 (a replica on the pre-rotate-kek key files signed
  the audit state under the old audit key; `audit verify` read BROKEN on every replica). Guard:
  `kek_epoch_test.go` (`TestKEKEpoch_DerivationFollowsTheKEK`, `_DatabaseWithoutEpochSeedsAndStarts`,
  `_OtherKEKRefusedAtStart`, `_InterruptedChangeCompletedByNewKEK`, `_ChangeSteps`),
  `kek_epoch_postgres_test.go` (pg-gated, `TestKEKEpoch_Postgres_RunningReplicaFencedByKEKChangeElsewhere`),
  `kek_epoch_check_test.go` (`TestKEKEpoch_CheckDecisionTable`, `_RotateDEKWithSweepFenced`), `internal/encryptionops/kek_epoch_writers_test.go`
  (`TestKEKEpoch_KeyWritersRefusedOnStaleKEKHost`), `server/admin/backup_kek_epoch_guard_test.go`
  (`TestBackup_RefusesStaleKEKKeyDir`, `_Postgres` pg-gated), end to end
  `server/kek_epoch_stale_writer_test.go`, `server/kek_epoch_stale_replica_test.go` and `server/kek_epoch_cross_replica_postgres_test.go`
  (pg-gated). A database that cannot be read is never "no system_metadata table": the four steps
  check the table with `tableprobe.Exists`, which returns the catalog query's error (gorm's
  `HasTable` discards it, #5095); guard `kek_epoch_unreadable_db_test.go`
  (`TestKEKEpoch_UnreadableDatabaseFailsClosed`, `_AbsentTableStillPasses`). **Not covered**: a server on the old key files that starts between the key files
  committing and the epoch swap (only a crash of the key-change command opens that window; the first
  start on the new key set closes it); audit checkpoint ticks of a replica fenced at runtime (a key
  change next to a live replica needs the presence lock bypassed, which `--force` no longer does
  on PostgreSQL: INV-ENCRYPTION-kek-change-never-forced-on-postgres); server binaries predating the epoch.
