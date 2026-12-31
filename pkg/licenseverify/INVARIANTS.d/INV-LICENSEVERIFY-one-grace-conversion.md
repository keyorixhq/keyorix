- **INV-LICENSEVERIFY-one-grace-conversion** The server (`Config.LicenseGrace`), `keyorix
  license install/status --grace-hours` (`graceOf`) and `keyorix bundle import
  --server-config` (`serverConfigGrace`) turn a configured number of hours into a grace window
  only through `GraceFromHours` (default `DefaultGrace`, 14 days; capped at `MaxGrace`), so one
  setting gives one verdict on every path; a `--server-config` that cannot be read or parsed is
  an error, never the default. Why: FABLE-INFOSEC-LICENSE-1 F5. Guard:
  `pkg/licenseverify/time_floor_test.go:TestGraceFromHours`;
  `cli/cmd/bundle_license_floor_test.go:TestBundleImportLicence_ServerConfigGrace`,
  `TestGraceOf_IsTheServerConversion`.
