- **INV-ROTATION-awsiam-no-delete-before-verified-list** `AWSIAMExecutor.GenerateUpstream` sends
  `DeleteAccessKey` for a key id only after the last `ListAccessKeys` exchange before it was
  delivered whole (framing/encoding intact), with final status 200, and parses as one well-formed
  `ListAccessKeysResponse` that names that key id; and below the two-key cap (fewer than two keys
  listed) it calls `CreateAccessKey` before any delete. A failed, truncated or non-200 list
  therefore deletes nothing. Why: rotation deletes live credentials, so the key set it acts on
  must be one IAM really answered. Guard: `internal/rotation` `FuzzAWSIAMRotateHostileIAM`
  (seed corpus under `go test`; oracles IAM-D1, IAM-D2 and IAM-D3, red-proved by scratch mutation of
  `awsiam.go`; D3 also red against the pre-#5606 `awsiam.go`). IAM-D3: at the two-key cap the key
  deleted before `CreateAccessKey` is Inactive in the delivered list, and with two Active keys the
  rotation is refused (keyorix issue #5606, owner decision: evict only an Inactive key). Two further findings (`HK-IAM-LIST-2XX-NOT-200`, `HK-IAM-GZIP-BOMB`) were fixed under issue #5620 and are now plain regression tests (INV-ROTATION-awsiam-client-hardened). **Not covered:** the
  credential returned on success, XML field mutation, redirects (the IAM client uses the SDK's
  default HTTP client), SigV4/TLS.
