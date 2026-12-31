- **INV-LICENSE-file-reload-never-drops-valid-licence** The server re-reads `license.path`
  every `ClockMarkInterval` (`server/wire_license.go:licenseFileReloader`, the `license_file`
  job) and swaps the gate's token (`Gate.SetToken`, atomic) only when the content changed: a
  file that cannot be read never replaces the licence in use; changed content that passes
  `licenseverify.Check` (well formed, signed by a trusted key) is used at once; changed content
  that does not is used only when the next reload reads exactly the same content; every swap
  logs the new state line. Why: FABLE-INFOSEC-LICENSE-1 F6. Guard:
  `server/wire_license_reload_test.go:TestLicenseFileReload_ReplacedLicenceIsUsedWithoutRestart`,
  `TestLicenseFileReload_MissingFileKeepsLicence`, `TestLicenseFileReload_HalfWrittenFileKeepsLicence`,
  `TestLicenseFileReload_InvalidContentThatStaysIsAdopted`, `TestLicenseFileReload_ChangingGarbageNeverAdopted`,
  `TestLicenseFileReload_ReadFaultKeepsLicence`;
  `pkg/licenseverify/time_floor_test.go:TestGate_SetTokenSwapsUnderLoad`, `TestCheck`. Does NOT
  protect against a writer that leaves a half-written file in place for longer than one
  interval (that content is what a restart would read too).
