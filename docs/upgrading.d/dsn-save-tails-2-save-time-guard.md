## Plaintext redis/mongodb and hostless postgres/mysql admin_dsn refused at save

A dynamic-secret `admin_dsn` that could never issue a lease is now refused when it is created or edited, with HTTP 400, instead of being stored:

- **redis or mongodb without TLS** (`redis://...`, `mongodb://...` without `tls=true`). Use `rediss://` or `tls=true` (`mongodb+srv://` already implies TLS). The message is the one the connection gave before: `... must use TLS (set dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport to permit a plaintext connection)`. With that operator setting a plaintext save is accepted and audited as `dynamic_secret.config_insecure_transport`; every lease issued from it then also writes a `dynamic_lease.insecure_transport` audit event.
- **postgres or mysql with no host** (`u:p@tcp()/db`, `u:p@/db`, `postgres:///db`, a key-value DSN without `host=`). Name the host; a unix socket path (`host=/var/run/postgresql`, `u:p@unix(/run/mysqld/mysqld.sock)/db`) counts.

Nothing stored is changed or deleted. At startup the log lists the stored configs that would be refused: plaintext redis/mongodb ones as `SECURITY: dynamic secrets: config <id> stores an admin_dsn ...` lines (issue from them already failed), hostless postgres/mysql ones as `WARNING: dynamic secrets: config <id> stores a <backend> admin_dsn that names no host` (the first 20, then a count). Replace the `admin_dsn` of each with `PATCH /api/v1/dynamic-secrets/configs/{id}/admin-dsn`.

A revoke of a lease on a mysql config whose password contains the text `compress=true` no longer fails.
