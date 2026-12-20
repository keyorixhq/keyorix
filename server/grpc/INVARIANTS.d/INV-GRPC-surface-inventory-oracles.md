- **INV-GRPC-surface-inventory-oracles** Every RPC the real server registers (read from
  `grpc.Server.GetServiceInfo`) has a gRPC row in `server/authzdiff/matrix.json` or a reasoned line
  in a one-row file under `grpc_surface_exempt.d/`; a stale exempt line or a matrix row for an unregistered method
  fails. Every method is driven in-process as anonymous, a garbage token, a viewer and an admin
  with an empty request and typed-bad requests: the status is never Internal, Unknown or DataLoss,
  a non-public method refuses anonymous and a garbage token with Unauthenticated or
  PermissionDenied, and the call reaches a handler or the method is listed with a reason in
  `grpc_surface_pending.tsv`, a list that can only shrink (`grpcSurfacePendingMax`). The REST and
  gRPC twins named by the matrix agree on the anonymous and viewer allow/deny decision. Why: the
  completeness and walk guards cover rejection of an unauthenticated call and a low-privilege
  caller, but nothing tied the registered method set to the matrix or drove every method with
  malformed input as each principal. Guard: `grpc_surface_guard_test.go`
  (`TestGRPCSurfaceInventoryGuard`, `TestGRPCSurfaceInventoryGuardCalibration`,
  `TestGRPCSurfacePendingRatchet`), `grpc_surface_oracle_test.go`
  (`TestGRPCSurfaceGenericOracles`, `TestGRPCSurfaceOracleCalibration`,
  `TestGRPCSurfaceRESTParitySpotCheck`). Not covered: methods needing an existing object are
  driven with non-existent ids only; write twins are not compared across transports; the NUL byte
  is not sent on Postgres (`pg-text-encoding-reject`, `gorm_identifier_EXPECTED_DIFFERENCE.md` row 8);
  reflection is not registered in the test server.
