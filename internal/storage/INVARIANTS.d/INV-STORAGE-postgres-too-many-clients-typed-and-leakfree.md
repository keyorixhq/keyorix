- **INV-STORAGE-postgres-too-many-clients-typed-and-leakfree** A connection attempt Postgres
  refuses with SQLSTATE 53300 (too many clients) surfaces from every Postgres pool of the
  storage layer (request, scheduler lock, named lock, and the migration and index helpers that
  open through `openPostgresSQLDB`) as `*PostgresTooManyClientsError`, matched by
  `errors.Is(err, ErrPostgresTooManyClients)` and still reaching the `*pgconn.PgError` through
  `errors.As`. The classification sits in `capacityConnector.Connect`, the one place all those
  pools share, so a refusal is counted in `keyorix_db_pool_too_many_clients_total` once and
  logged at most once a minute with the per-replica, replica-count and server-slot numbers and
  both fixes. The error's own text is fixed and never repeats the DSN, host, port, user,
  database or password that the driver's connect error carries. The typed error also unwraps to `core/storage.ErrStorageReadUnavailable` (the value behind
  `core.ErrStorageReadUnavailable`), so every REST route answers it 503 + `Retry-After` with code
  `storage_unavailable` and every gRPC service `Unavailable` with reason `storage_unavailable`
  (PG-STORAGE-UNAVAILABLE-1; `server/http/handlers/pg_too_many_clients_503_test.go`,
  `server/grpc/services/pg_too_many_clients_unavailable_test.go`). Why: PERF-HA-BASELINE-1 F4: three
  replicas with default pools exceeded `max_connections=100` and the refusals surfaced as
  anonymous 503s and a locked-out admin. Guard: `postgres_capacity_error_test.go`
  (`TestClassifyPostgresCapacityError`, `TestCapacityConnector_ThroughDatabaseSQL`,
  `TestTooManyClientsLog_AtMostOncePerMinute`, `TestCapacityConnector_RealServerRefusal` pg-gated),
  `pool_budget_replicas_test.go:TestPostgresPoolHeadroomWarning_Replicas` for the startup budget.
  **Not covered**: the native read pool (`pgxpool`) counts and logs its 53300 refusals through
  `capacityConnectTracer` but hands the driver's own error to its caller, not the typed one; it serves only
  the credential and permission lookups, which answer 503 for any non-verdict error
  (`internal/core/pg_too_many_clients_class_test.go`).
