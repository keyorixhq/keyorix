### Added

- A PostgreSQL connection that the server refuses with SQLSTATE 53300 ("too many clients") is now a typed storage error (`errors.Is(err, storage.ErrPostgresTooManyClients)`) whose text does not repeat the DSN or host. It is counted in the new `keyorix_db_pool_too_many_clients_total` metric and logged at most once a minute with the connections per replica, the replica count and the server's usable slots, plus the two fixes. The HTTP and gRPC status is unchanged.

### Changed

- The start-up PostgreSQL pool-headroom warning now multiplies the per-replica connection total by `security.auth_rate_limit_fallback.replicas` (1 when unset), so three replicas on the default pools are flagged against the default `max_connections = 100`.

### Documentation

- [docs/SIZING.md](docs/SIZING.md) has a new section, "PostgreSQL connection budget for multiple replicas": the rule, the two ways to fit, and what the 53300 counter and log line mean.
