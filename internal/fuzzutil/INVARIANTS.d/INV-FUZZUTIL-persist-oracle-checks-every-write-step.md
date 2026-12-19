- **INV-FUZZUTIL-persist-oracle-checks-every-write-step** `internal/fuzzutil/persist`
  arms every storage call that a wired operation makes, once as an injected error
  and once as a crash. The calls are enumerated from the unfaulted run, not from a
  list. Each point gets a reopen of the live file and of the crash image (database
  files copied by `faultstorage.FaultyStorage.OnFire` before the call takes
  effect). It checks that the file opens, keeps the first boot's schema, passes
  the audit chain, and shows only the before or after state (see
  `docs/fuzzing/persist-oracle.md` for the full list). A target whose snapshot
  cannot tell before from after fails, and so does a `knownOpen` row that matches
  nothing. Why: ORACLE-PERSIST-1. Watched red at the parents of the fixes for
  registry classes KFZ-110 (#1996, half-written project/secret), KFZ-113 (#2041,
  failure reported after the access request committed) and KFZ-124 (#2105, schema
  changed on second boot); each class disappears at its fix commit. Guard:
  `TestPersistOracle` (`internal/fuzzutil/persist`, skipped under `-short`) and
  `FuzzPersistSequence`; the `OnFire` hook timing by
  `TestFaultyStorage_OnFire_RunsOnceAtTheFiringCallBeforeItsEffect`
  (`internal/faultstorage`). NOT covered: power loss (the image models a process
  kill), a crash inside one storage method, Postgres, and operations not wired in
  `ops_test.go`.
