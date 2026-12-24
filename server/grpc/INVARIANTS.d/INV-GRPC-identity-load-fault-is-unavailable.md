- **INV-GRPC-identity-load-fault-is-unavailable** A storage fault while the auth
  interceptor loads an authenticated user's roles and permissions (`GetUserIdentity`,
  `identityLoadRefusal` in `interceptors/auth.go`), of any shape but a positive not-found
  (`core.ReadFault`), is refused `codes.Unavailable` with the fixed text the services use
  for an authorization outage, never `Internal`; the cause goes to the server log only. A
  positive not-found stays `Internal`. Every case is a refusal: the handler is never
  reached. Why: #6003 (a scan error there told clients "internal error", so none retried).
  Guard: `interceptors/auth_identity_load_unavailable_test.go`
  (`TestIdentityLoadRefusal_StorageFaultIsUnavailable`,
  `auth_identity_load_wired_test.go` `TestAuthInterceptor_IdentityLoadStorageFault_IsUnavailable`); `server/faultops`
  `TestAuthorizeLookup_ScanFaultIsOutageNotVerdict` (gRPC secret read, scan fault on
  `GetUserPermissions#1`, same status and text as the other lookups).
