# gRPC surface inventory: exempt methods, one file per row

Read by `TestGRPCSurfaceInventoryGuard` (`server/grpc/grpc_surface_guard_test.go`); `docs/fuzzing/grpc-surface.md` explains the guard.
A registered gRPC method that is neither a gRPC row of `server/authzdiff/matrix.json` nor listed here fails the guard.

## Adding or removing a row

- One file per row, holding exactly one line of two tab-separated fields: `service/Method` and a reason of at least 20 characters.
- The file name is the method with `/` written as `__`, plus `.tsv` (for example `keyorix.v1.FooService/Bar` is `keyorix.v1.FooService__Bar.tsv`).
The loader rejects a file whose name does not match its row, so one method cannot sit in two files.
- A stale row (method no longer registered, or now in the matrix) fails the guard: delete its file in the same PR. Never edit another PR's file.
- Files that do not end in `.tsv` (this README) are ignored.
