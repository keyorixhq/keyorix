- **INV-ADMIN-diagnose-runs-config-only-boot-refusals** For every refusal the server's boot path can
  raise before its first listener binds, `admin diagnose` either runs it read-only and prints it under the
  label boot prints (`[FAIL] transport security: ...`, `[FAIL] key file security: ...`, with boot's own text),
  or prints `[SKIP] <name> (not checked by diagnose: <why>)`; it never ends with "All startup checks ...
  passed" while a check it ran failed (a refusal fails the command at the end, so the later checks are still
  shown). The cleartext rule, the loopback-names rule and the ADR-126 upgrade grace are one decision,
  `servercert.JudgeCleartextRule`, called by start-up, `admin validate --posture` and diagnose; the grace state
  is one reader (`internal/upgradegrace`), and the key-file permission, SCIM token and key-file-set checks are
  one implementation each (`internal/bootchecks`). Boot's `runStartupValidation` runs as the `startup validation`
  line through `startup.ValidateStartupReadOnly` (same variant and grace as boot, auto-fix never applied), in
  boot's order: after the ADR-112 database read boot makes when a key is left at its default (one condition,
  `upgradegrace.ImplicitDefaults`; opening a local database tightens its mode) and before every other diagnose
  line that opens the database. `checkTransportTLSPosture` (package `main`, not importable)
  is mirrored by `admin.CheckTransportTLSPosture`. Why: #5161 (diagnose said "passed" on a config boot refused
  with exit 78). Guard: `server` `TestBootRefusalsAreCoveredByDiagnose` (a new boot step must be run by diagnose
  or listed with a reason in `admin.BootCoverage`; proven by `TestBootCoverageCheck_CatchesAPlantedStep`),
  `TestCleartextVerdict_EveryCallSiteUsesJudge`, `TestDiagnoseTransportTLSMatchesBoot`; `server/admin`
  `TestDiagnose_RefusesCleartextOnTheNetwork`, `TestDiagnoseTransport_UpgradeGrace`,
  `TestDiagnose_SaysWhichBootStepsItDoesNotCheck`, `TestDiagnose_RefusesWorldReadableDatabase`,
  `TestDiagnose_StartupValidationUpgradeGraceWarns`, `TestDiagnose_DatabaseTightenedBeforeValidationLikeBoot`; `internal/startup` `TestValidateStartupReadOnly_ReportsInsteadOfFixing`.
  **Not covered**: a refusal raised inside a step that is only skipped (`initializeCoreService` and the core
  wiring steps, the pooler probe, `startPrivateCA`) is not seen until the server starts;
  the ratchet recognises boot steps by the shapes listed in `server/diagnose_boot_coverage_test.go` and does
  not see a refusal added inside a skipped step.
