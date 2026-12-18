# docs/guard-mutants.d

One file per guard test that has a mutant calibration (RATCHET-MUTANT-1): a
calibration test that feeds the guard's decision logic a clean input (no finding)
and a minimal mutant that breaks the invariant (a finding), so the guard is known
to go red. File name `<package path with / as __>__<GuardTest>.tsv`, one
tab-separated row:

    guard_test	package	calibration_test	harness	note

- `harness`: `guardrules` when the calibration calls `guardrules.Calibrate`
  (`internal/guardrules/mutant.go`; the meta test checks the call), `own` for a
  calibration written before the harness.
- Both tests must exist in `package` (`TestGuardMutants_RowsNameRealCalibrations`).

To calibrate a guard: move its decision into a pure `func(facts) []string`, call it
from the guard, and call `guardrules.Calibrate` with `Clean` and `Mutant` cases.
