- **INV-STORAGE-sqlite-fdatasync-default-and-explicit-false** Every path that opens the SQLite
  database through this package (`createLocalStorage`, `OpenGormDB`) applies
  `storage.database.fdatasync` through `applySQLiteFdatasync`: an absent key switches the process to
  `fdatasync(2)` (the default, `config.DefaultFdatasync`), an explicit `false` switches it to
  `fsync(2)` even when an earlier open switched it on, and the switch is never applied on the
  PostgreSQL path. Before switching on, one `fdatasync` on a probe file next to the database must
  succeed; a refusal keeps `fsync` and logs one warning, so a syscall filter that refuses
  `fdatasync` never turns commits into I/O errors. Why: ADR-112, amendment 2026-12-31. Guard:
  `internal/storage/factory_sqlite_fdatasync_default_test.go` (`TestCreateLocalStorage_Fdatasync_OnByDefault`,
  `TestCreateLocalStorage_Fdatasync_ExplicitFalseWins`, `TestOpenGormDB_Fdatasync_SameDefault`),
  `factory_sqlite_fdatasync_test.go` (`TestCreateLocalStorage_Fdatasync_ProbeRefusedKeepsFsync`,
  `TestCreateStorage_Fdatasync_PostgresUntouched`) and the real-filter test
  `factory_sqlite_fdatasync_seccomp_linux_test.go`. **Not covered**: a caller that opens the SQLite
  file with `sql.Open` directly (`internal/auditverify` reads only; it never commits), and a
  seccomp filter whose action kills the process (it dies at the probe, by design).
