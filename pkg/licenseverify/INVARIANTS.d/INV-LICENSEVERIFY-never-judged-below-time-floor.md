- **INV-LICENSEVERIFY-never-judged-below-time-floor** `EvaluateWithClock` judges a licence at
  `max(host clock, mark - ClockMarkSkew, floor)`; the floor is a time not stored in any
  database (the build date compiled into the binary, `BuildTimeFloor`, never earlier than
  `MinTimeFloor`; for `keyorix bundle import` also the signed `released_at` of the last
  verified import in `--dest`), so a set-back clock never revives a licence that expired
  before the floor, even with the clock mark deleted, while a licence in date at the floor keeps
  granting with a `WARNING` naming the clock and the floor. A clock at or after both bounds gives
  exactly `Evaluate`'s verdict. Why: FABLE-INFOSEC-LICENSE-1 F3 (probe E-RESTORE-1),
  FABLE-INFOSEC-SUPPLY-1 F5. Guard:
  `pkg/licenseverify/time_floor_test.go:TestEvaluateWithClock_FloorNeverRevivesExpired`,
  `TestEvaluateWithClock_FloorKeepsInDateLicence`, `TestEvaluateWithClock_ClockAtOrAfterFloorIsUnchanged`,
  `TestEvaluateWithClock_LaterOfMarkAndFloorWins`, `TestBuildTimeFloor`, `TestGate_TimeFloor`;
  `server/wire_license_reload_test.go:TestWireLicense_TimeFloorJudgesSetBackClock`;
  `cli/cmd/bundle_license_floor_test.go:TestBundleImportLicence_BuildDateFloor`,
  `TestBundleImportLicence_LastVerifiedImportFloor`;
  `cli/internal/cliversion/makefile_ldflags_test.go:TestMakefileCLIInjectsBuildDate`. Does NOT
  protect against a rebuilt binary (public source: a later build date or no check at all), or a
  clock set back to a time after the floor.
