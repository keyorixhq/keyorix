- **INV-ROTATION-awsiam-no-delete-before-verified-list** `AWSIAMExecutor.GenerateUpstream` sends
  `DeleteAccessKey` for a key id only after the last `ListAccessKeys` exchange before it was
  delivered whole (framing/encoding intact), with final status 200, and parses as one well-formed
  `ListAccessKeysResponse` that names that key id; and below the two-key cap (fewer than two keys
  listed) it calls `CreateAccessKey` before any delete. A failed, truncated or non-200 list
  therefore deletes nothing. Why: rotation deletes live credentials, so the key set it acts on
  must be one IAM really answered. Guard: `internal/rotation` `FuzzAWSIAMRotateHostileIAM`
  (seed corpus under `go test`; oracles IAM-D1 and IAM-D2, red-proved by scratch mutation of
  `awsiam.go`). **Known gap, not an invariant:** at the two-key cap one old key is deleted BEFORE
  `CreateAccessKey`, and after a failed create it stays deleted (keyorix issue #5606, owner
  decision pending); recorded as `HK-IAM-REVOKE-BEFORE-MINT` and replayed by
  `TestAWSIAMHostileKnownFindingsReproduce`, which goes red when it is fixed. Two further open findings are parked as Known entries (`HK-IAM-LIST-2XX-NOT-200`, `HK-IAM-GZIP-BOMB`; TODO-ISSUE). **Not covered:** the
  credential returned on success, XML field mutation, redirects (the IAM client uses the SDK's
  default HTTP client), SigV4/TLS.
