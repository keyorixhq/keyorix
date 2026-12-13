### Fixed

- **A PostgreSQL pilot that runs out of connections answers 503, not 500.** A connection PostgreSQL refuses with SQLSTATE 53300 ("too many clients") now matches `core.ErrStorageReadUnavailable`, so every REST route answers `503` with `Retry-After` and the error code `storage_unavailable`, and every gRPC service answers `Unavailable` with the reason `storage_unavailable`; before, routes that classify by error type answered `500` or `Internal`. The response text is fixed and repeats no host, user or driver text. Guarded by `TestTooManyClients_RESTMappersAnswer503`, `TestTooManyClients_RealRoutesAnswer503` and `TestTooManyClients_GRPCMappersAnswerUnavailable`.

### Documentation

- [docs/SIZING.md](docs/SIZING.md) and the `keyorix_db_pool_too_many_clients_total` help text now say that a refused connection is a `503` (gRPC `Unavailable`) on every path, not only on the paths that already classified it.
