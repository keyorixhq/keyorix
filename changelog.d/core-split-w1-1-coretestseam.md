### Internal
- **`scripts/refactor/coretestseam`: seam codemod for the ADR-121 test moves.** It rewrites
  `internal/core` in-package test files to reach `KeyorixCore.storage` and `.now` only through
  the existing exported test seams (`StorageForTesting()`, `EffectiveNow()`,
  `SetClockForTesting(f)`) and turns `&KeyorixCore{storage:, now:}` literals into
  `bareCoreForTest(s, now)` (new `internal/core/bare_core_kit_test.go`: `NewKeyorixCore` plus a
  zero password policy). It is type-aware (only selectors on `KeyorixCore` fields), refuses to
  write on any type error, and prints what it left per file. Applied to
  `account_sessions_test.go`, `machine_audit_test.go` and `project_stats_test.go`. No
  production code changes.
