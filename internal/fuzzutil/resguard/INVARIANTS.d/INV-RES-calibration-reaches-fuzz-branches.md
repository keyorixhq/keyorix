- **INV-RES-calibration-reaches-fuzz-branches** A budgeted target's calibration
  corpus must reach every branch the accumulated fuzz corpus reaches, and must hold
  one seed per hostile class (length at its maximum, length over the product cap,
  nesting to depth, repeated small units, an empty message), or the target states
  why a class does not apply. Coverage alone cannot show the classes: a branch
  reached with a small length reads as covered.
  Why: pgx budgets of 2026-12-10 (cold allocation 1.44-1.67 MB against 1.40-1.42 MB
  ceilings; 24 bytes per claimed DataRow field from a 16-bit count) and the SSL case
  (89 KB against a 77 KB budget): the rule was a note and was broken twice.
  Guard: REPORT-ONLY for now. `TestCalibrationGapRedGreen` (`scripts/fuzzing/calgap`)
  proves the gap report fires on a fixture whose calibration lacks a large-count seed
  and is silent after the seed is added; `TestCalgapMissingClassesRedGreen`
  (`internal/fuzzutil/resguard/calgap_test.go`) does the same for a missing hostile
  class. The report becomes a failure with `calgap -enforce` / `RESGUARD_CALGAP_ENFORCE=1`,
  a human decision after the two-week review of the reports (2026-12-26 earliest),
  never a date check in code. Wired for the five pgx and three mysql targets only; the
  other budget files are UNGUARDED (TODO-ISSUE).
