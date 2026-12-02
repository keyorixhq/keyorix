# Rotation simulate returns the raw storage error to the caller

Found by `FuzzCanaryLeakUnderFault` / `TestCanaryLeakAcrossSecretOperations` once the injected
storage error carried row data (`faultRowDataToken`).

`POST /api/v1/secrets/{id}/rotation/simulate` builds the `policy_exists` check message with
`fmt.Sprintf("could not list rotation policies: %v", err)` (`internal/core/rotation_dryrun.go`,
`checkPolicyExists`, both queries) and the handler returns it in the response body. A database
driver error can quote the failing row or key, so the caller sees internal text. Every other
route in the canary sweep keeps the storage error out of the response.

Suggested fix: return a fixed message (`could not list rotation policies`) and log the error.
Severity is low: the caller needs `rotation:simulate` on the secret, and the text is a driver error.

Test infra tolerates this one site (`knownRotationSimulateEcho` in
`server/faultops/canary_leak_fault_fuzz_test.go`) until it is fixed.
