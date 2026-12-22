- **INV-GRPC-nul-input-refused-before-handler** A NUL character (U+0000) in any string
  field of an authenticated gRPC request (nested messages, repeated fields, map keys and
  map values included; for a stream, every received message) is answered InvalidArgument
  by `NULInputInterceptor` / `StreamNULInputInterceptor`, chained after the auth
  interceptor and before the service handler, the same refusal as REST's
  `RejectNULInput` (`INV-HTTP-nul-input-refused-before-storage`). The status text names
  the field path (field names only) and never the content, a map key or an index. A
  caller without valid credentials still gets Unauthenticated. The only exemption is the
  secret value payload, named in one table (`nulExemptFields`):
  `CreateSecretRequest.value` and `UpdateSecretRequest.value`, encrypted before storage.
  Why: a NUL reaching PostgreSQL answered Internal (SQLSTATE 22021) for a malformed
  request, invisible on SQLite, and REST and gRPC disagreed on what input is valid.
  Guard: `interceptors/nul_input_test.go` (`TestNULInput_FieldScreen`,
  `TestNULInput_UnauthenticatedStaysUnauthenticated`,
  `TestStreamNULInput_EveryReceivedMessageScreened`,
  `TestNULExemptMessagesStringFieldsAreReviewed` fails when a string field is added to an
  exempt message without review); `server/http/nul_input_grpc_pg_test.go`
  (`TestNULInput_GRPCPostgresAnswersInvalidArgument`, PostgreSQL through the real
  `NewServer` chain); `FuzzConnectRefScopingGRPC` (a NUL ref inside a granted prefix is
  refused on both transports). Not covered: `bytes` fields, gRPC metadata headers, the
  public health probes (no authenticated principal, as REST probes sit outside `/api/v1`),
  string fields of a message nested inside an `Any` (no request message uses one).
