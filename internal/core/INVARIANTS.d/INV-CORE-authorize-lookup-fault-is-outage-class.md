- **INV-CORE-authorize-lookup-fault-is-outage-class** A failed authorization lookup on
  the authorize path, other than a positive not-found, is an `authorizeReadFault`
  (`authorizeLookupFault`), whatever its shape, so `IsAuthorizeTransient` reports it and
  the gates answer 503 / `Unavailable`: role resolution (`ResolveUserPermissionAt` in
  `userHasScopedPermission`, `ResolveMachinePermissionAt` in `AuthorizePrincipal`),
  role-scope discovery (`GetUserRoleScopes` / `GetMachineRoleScopes` in
  `HoldsPermissionInAnyScope`), the share term (`ListSharesBySecret` and
  `IsProjectMember` in `activeShareGrant`) and the live-owner membership
  (`IsProjectMember` in `requireLiveOwnerAuthority`). The answer is still a denial, with
  fixed text that repeats nothing of the cause. The request's target read
  (`secretForDecision`) keeps its uniform 403 (STORAGE-ERR-CLASS-4). The cause stays
  in the server log: the 503 / `Unavailable` refusal helpers (`authorizeLookupUnavailable`,
  `refuseUnlessAuthorized`, gRPC `authorizeUnavailable`) and the two log lines that print a
  failed lookup (`CheckSecretPermission`'s RBAC fallback, `system.go` `canSystemWrite`) log
  `StorageReadFaultDetail`, not the fixed text. Why: #5978 (a scan
  error on these reads answered 403 / `PermissionDenied`, and the fuzzer's
  connection-shaped fault hid it). Guard: `internal/core`
  `TestAuthorizeLookupScanFault_IsOutageClass`; `server/faultops`
  `TestAuthorizeLookup_ScanFaultIsOutageNotVerdict` (REST and gRPC, scan-shaped fault on
  every authorization lookup the request makes); the log cause by `server/grpc/services`
  `TestErrFamily7_*LogsTheStorageFaultCause` and `server/http/handlers`
  `TestSystemInfo_GlobalProbeOutageOmitsAdminFieldsAndWarns`. **Not covered**: the gRPC auth
  interceptor's identity load (`GetUserIdentity`) answers `Internal` for any fault; it is
  not a verdict and is tracked in #6003.
