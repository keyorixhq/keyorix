- **INV-CORE-secret-acl-walk-fault-is-outage-class** A failed read of the per-secret ACL
  walk (`HasSecretACL`: `GetSecretACL`, `GetSecretAncestors`, the grant node's `GetSecret`,
  the grantee's `IsProjectMember`) other than a positive not-found is an
  `authorizeReadFault`, whatever its shape, so `IsAuthorizeTransient` reports it and the
  gates answer 503 / `Unavailable`. The answer is still a denial and is the same fixed text
  whether or not an ACL row exists. A positive not-found stays the denial it was. Why:
  #5972 (a scan error on three of the reads answered 403 / `PermissionDenied`, and the
  fuzzer's connection-shaped fault hid it). Guard: `internal/core`
  `TestSecretACLWalkScanFault_IsOutageClass`; `server/faultops`
  `TestSecretACLWalk_ScanFaultIsOutageNotVerdict` (REST and gRPC, scan-shaped fault on
  every read). **Not covered**: reads outside the walk on the same authorize path (role
  resolution, the share term) still answer a non-connection fault as a denial (#5978).

