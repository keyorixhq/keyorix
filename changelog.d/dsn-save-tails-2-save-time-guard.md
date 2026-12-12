### Security
- **A plaintext redis or mongodb `admin_dsn` is refused when it is saved.** `redis://` and a `mongodb://` URI without `tls=true` were stored and refused only when a lease was issued. Create and update now refuse them with the same message the connection gives ("must use TLS"), HTTP 400, unless the operator sets `dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport`. `rediss://` and `mongodb+srv://` are unchanged. Guarded by `TestDynamicSecrets_CreateConfig_RefusesPlaintextNoSQL` and `TestDynamicSecrets_UpdateAdminDSN_RefusesPlaintextNoSQL`.

### Fixed
- **A postgres or mysql `admin_dsn` that names no host is refused when it is saved** (`u:p@tcp()/db`, `u:p@/db`, `postgres:///db`, `dbname=x user=y`). The drivers use the local host for it and the egress guard refuses that, so the config could never issue. Unix socket forms and every form that names a host are still accepted.
- **Revoke no longer fails for a legacy mysql `admin_dsn` whose password contains `compress=true`.** The revoke re-check read the password as an option; it now reads the DSN's structure only.
- **The startup log lists stored DSNs the save guard now refuses**: a stored plaintext redis/mongodb `admin_dsn` in the existing SECURITY lines, and a stored postgres/mysql `admin_dsn` with no host as a WARNING per config (config id only, first 20). Startup is never blocked.
