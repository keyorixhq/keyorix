- **INV-CORE-sod-policy-create-unfinished-scan-recorded** After `CreateSoDPolicy` commits a
  policy, its scan for principals who already hold both permissions never ends silently: a scan
  that did not finish (a `ListUsers` error on any page, a user or machine identity whose
  permissions could not be read, i.e. `SoDViolationsReport.Degraded`, the same signal
  `DetectSoDViolations` hands the operator, or a panic) is logged at `SECURITY: WARN` with the
  cause and recorded as one Success=false `sod.pre_existing_violations` audit row that names the
  policy, the count found before the scan stopped and that the scan must be repeated
  (`DetectSoDViolations`), without the storage error text. The create still returns the committed
  policy (no error, no panic). A finished scan writes the Success=true row only when it found
  violations. Why: SOD-SCAN-1, the scan error was dropped (`scanErr == nil && ...`) and the
  degraded report ignored, so "no event" read as "no pre-existing violations"; a panic in the scan
  answered HTTP 500 over the committed policy.
  Guard: `sod_preexisting_scan_incomplete_test.go` (user scan error, machine scan error, later
  page of users, panic; real SQLite, rows read back) and `server/faultops`
  `TestSoDPolicyCreate_ScanFault_IsRecordedNotFailed` (through the real harness and every oracle)
  with the corpus entry `FuzzIOFaultOperations/sod-policy-create-scan-read-fault`.
  **Not covered**: the audit row itself is best-effort (a failing audit write leaves only the log
  line, as on a sticky disk fault).
