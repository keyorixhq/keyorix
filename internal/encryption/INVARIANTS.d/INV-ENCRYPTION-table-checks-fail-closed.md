- **INV-ENCRYPTION-table-checks-fail-closed** A key step that skips its work when a table is
  absent (the KEK epoch steps, `RecoverInterruptedRotation`'s redo-marker read, the start-up decrypt
  probe, the `tls_ca` sweep and its verifier, the PostgreSQL swept-table lock) asks with
  `tableprobe.Exists` and fails on its error. gorm's `Migrator().HasTable` discards the catalog
  query's error, so an unreadable database read as "table absent": the KEK fence passed with nothing
  read, a recovery discarded the pending DEK, and the sweep left the private CA's issuer key under
  the DEK it then wiped. Why: #5095. Guard: `internal/storage/tableprobe/no_fail_open_hastable_guard_test.go:TestNoFailOpenHasTable`
  (no `HasTable` call in non-test code under internal/ and server/ outside its exempt list),
  `kek_epoch_unreadable_db_test.go`, `fail_open_table_checks_test.go`,
  `internal/storage/tableprobe/tableprobe_test.go` (`TestExists_Postgres` pg-gated). **Not covered**:
  `HasTable` reached through a function value or an interface, and the cli/ and operator/ modules.
