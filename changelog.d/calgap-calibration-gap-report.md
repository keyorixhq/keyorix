### Fixed

- Test tooling: `scripts/fuzzing/calgap` reports, per resguard-budgeted fuzz target, the code the fuzz corpus reaches and the calibration corpus does not (with the cold allocation of the first input that reached it) and the hostile seed classes the calibration corpus lacks. Report-only; no behaviour change.
