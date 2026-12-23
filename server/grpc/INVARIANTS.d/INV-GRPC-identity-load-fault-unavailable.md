- **INV-GRPC-identity-load-fault-unavailable** After the credential validates, the auth
  interceptor loads the caller's roles and permissions (`core.GetUserIdentity`). A failed read
  there, of any shape (connection refused, scan error, missing table), refuses the RPC with
  Unavailable and the fixed `core.StorageReadUnavailableMessage`, never reaches the handler,
  never repeats the driver text, and does not spend the peer IP's failed-auth budget; only a
  positive not-found stays Internal. Why: #6003: every such error answered Internal, so a client
  was told "internal error" during a storage outage instead of "retry". Guard:
  `interceptors/auth_identity_load_unavailable_test.go`
  (`TestAuthInterceptor_IdentityLoadStorageFault_IsUnavailable` on both reads,
  `TestStreamAuthInterceptor_IdentityLoadStorageFault_IsUnavailable`,
  `TestAuthInterceptor_IdentityLoadPositiveNotFound_StaysInternal`).
<!-- section: Interceptor chain (`server/grpc/interceptors`) -->
