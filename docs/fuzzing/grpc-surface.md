# gRPC surface: inventory guard and generic oracles

Brings the gRPC surface under the same kind of checks as the REST surface
(`docs/fuzzing/handler-oracle-coverage.md`). Test and harness code only:
`server/grpc/grpc_surface_guard_test.go`, `server/grpc/grpc_surface_oracle_test.go`,
`server/grpc/grpc_surface_exempt.d/`, `server/grpc/grpc_surface_pending.tsv`.

## Inventory guard

The method set is read from the registered server (`grpc.Server.GetServiceInfo`), never
from a list. A registered method must be a gRPC row of `server/authzdiff/matrix.json` or a
one-row file in `grpc_surface_exempt.d/` (`service/Method`, TAB, reason of at least 20
characters; layout in that directory's `README.md`). Today the exempt directory cannot hold a
valid row: `TestMatrixKeysAreCurrent` (`server/authzdiff/matrix_fresh_test.go`) already requires
the matrix gRPC keys to equal the registered methods, so an exempted method fails there first.
Failing cases: registered method in neither place; exempt line for a method that is not
registered or is already in the matrix; matrix row for a method the server does not register.

`grpc_surface_pending.tsv` lists methods the oracles cannot yet drive to a handler, each
with a reason. It is a ratchet: `grpcSurfacePendingMax` (PENDING_MAX) must equal the file's
length, so the list can only shrink, and a pending method that now reaches its handler fails
as stale.

## Generic oracles

Every method (unary and streaming) is called in-process over bufconn against the real
services (SQLite; Postgres too when `KEYORIX_TEST_PG_DSN` is set) as anonymous, a garbage
token, a viewer and an admin, with four request shapes: empty, typed-max, typed-min and
plausible values naming objects that do not exist (so the shapes never touch an existing
object; typed shapes may still create new rows, e.g. CreateProject).

| Oracle | Property |
|--------|----------|
| G1 | the status is never Internal, Unknown or DataLoss |
| G5 | a non-public method answers anonymous and a garbage token with Unauthenticated or PermissionDenied |
| G3 | canary: some principal got a status other than Unauthenticated, Unimplemented or ResourceExhausted, i.e. the call reached a handler (a PermissionDenied from an interceptor gate also counts, so G3 is weaker than "reached the handler body") |

`TestGRPCSurfaceOracleCalibration` runs the same driver against a scratch server whose
methods break each oracle (Internal for any authenticated call; no authentication at all;
Unimplemented), and checks a known-good method passes all three.

## REST/gRPC parity spot check

For each REST GET op of the matrix, the gRPC read ops whose non-generic core entries are
the same set are its twins (a superset is a different operation, not a twin). The twins are
called as anonymous and viewer on both transports; when both answers are an access decision
(allowed, or denied), the decisions must agree. An admin leg on the REST side proves the
REST requests reach their handlers.

## Scope

NUL bytes are not sent on Postgres: the typed-min string loses its leading `\x00` there,
because Postgres refuses to bind a NUL byte in a list filter (SQLSTATE 22021) and the list
handlers answer Internal. This is the known, fail-closed backend difference class 8,
`pg-text-encoding-reject` (`internal/storage/store/gorm_identifier_EXPECTED_DIFFERENCE.md`, row 8).
SQLite still receives the NUL byte. Internal is not tolerated by status code anywhere.

Reflection is outside the test: it is registered only when `cfg.Server.GRPC.ReflectionEnabled`
is set, and the test builds the server with an empty config.

Not covered: methods needing an existing object are only driven with non-existent ids (the
authorization walks in `authz_walk_*_test.go` use canary objects); write twins are not
compared across transports.
