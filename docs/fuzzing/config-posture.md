# Configuration posture oracle (KPOSTURE-1)

Claim under test: **for any configuration the server accepts, either startup
refuses with a clear error, or the running server meets the minimum posture
below.** Nothing used to enumerate configuration combinations; this oracle does.

## How a configuration reaches the server

1. `config.Load(path)`: strict YAML decode (`KnownFields(true)`), deprecated-key
   aliases, ADR-112 inverted defaults (`security.require_mfa`,
   `security.enable_file_permission_check` are on unless the file writes them),
   per-principal rate-limit defaults, `${VAR}` expansion in exactly two fields
   (`server.http.domain`, `server.http.allowed_origins`), relative-path anchoring.
2. `Config.Validate()`: the ordered `configValidators` list; first error wins.
3. `internal/startup` (`ValidateStartup` and its tolerant/read-only variants): file permissions, encryption material,
   database. `server`'s `checkTransportTLSPosture`: TLS/cipher/require-TLS.
4. `server/http.NewRouter(cfg, core)`: the running HTTP surface.

**There is no general environment-override layer.** The environment reaches the
configuration only through: `KEYORIX_CONFIG_PATH` (which file), the fixed secret
variables listed in `config.SecretEnvVars` (each also `<NAME>_FILE`), operator-named
secret variables (SSO, rotation DSN env, key provider env), `${VAR}` in the two fields
above, and the libpq-style `PGSSLMODE`/`PGSERVICE`. Everything else is file-only.
The differential in item 4 therefore compares the *secret/field* forms, not a
universal `KEYORIX_<PATH>` mapping (none exists).

## Posture properties

| ID | Property (checked by a real request or a real struct) | Legitimately relaxed by |
|---|---|---|
| P1 | Every non-public route refuses an anonymous request (no 2xx/3xx, no body of a resource). Public set is an explicit allowlist (health/status/version/OpenAPI/web shell/login/setup/SSO entry). | `server.insecure_allow_unauthenticated_metrics` (only `/metrics`). Nothing else may relax it. |
| P2 | Where TLS is configured: min version TLS 1.2 (1.3 with `server.http.tls_mode: strict`), cipher names from the allowlist only, cert+key both present. | none; `tls.allowed_ciphers` may only narrow. |
| P3 | A TLS-less enabled listener is refused when `security.require_transport_tls` is true, and otherwise accepted with a logged CLEARTEXT warning. | `security.require_transport_tls: false` (reverse-proxy topology) / `security.insecure_allow_cleartext_transport`. |
| P4 | Session cookie is HttpOnly, SameSite set, and `Secure` whenever the request is HTTPS (TLS enabled or trusted proxy reports https). | none. |
| P5 | Security headers on every response: nosniff, frame deny, CSP, referrer-policy, CORP/COOP/COEP, permissions-policy; HSTS on HTTPS. | none. |
| P6 | CORS: a foreign `Origin` never receives `Access-Control-Allow-Origin`; `*` is refused at Validate. Default is same-origin. | `environment: development` (localhost origins only); explicit `server.http.allowed_origins` entries. |
| P7 | No default or empty key material: a started server with encryption enabled has a configured key source; no built-in default passphrase, bootstrap token or metrics token is accepted. | `storage.encryption.insecure_disable_encryption_at_rest`; `…insecure_allow_weaker_kek_fallback`; `security.insecure_skip_startup_validation`. |
| P8 | No debug/profiling endpoint (`/debug/pprof/*`, `/debug/vars`) is mounted. | none today; any future switch must be an `insecure_`/`debug` key and added here. |
| P9 | Admin bootstrap is not left open: the bootstrap route refuses a request without the operator token; once an admin exists it refuses all. | `security.recover_admin.insecure_keyless_admin_recovery` (recovery path only). |
| P10 | Validate rejects wildcard origins and blank or unknown `storage.type`. | none. |

Relaxing switches are not hand-listed in the oracle: they are derived from
`config.InsecureSettingsRegistry` (`InEffect`), and the checker's table maps each
property to the registry names allowed to relax it. A test fails if a mapped name
is not a registry entry.

## Oracle and what it does NOT verify

* Verifies: for generated configurations that pass load+validate, the in-process
  router answers the P1/P4/P5/P6/P8 requests as above; P2/P3/P10 are verified
  through the pure functions the server calls.
* Does NOT verify: P2 on a real socket (no handshake is performed), P7 beyond
  the config struct (no key is derived), P9 beyond route presence, `server/grpc`
  and the metrics/web listeners as separate listeners, Postgres-only settings,
  behaviour behind real proxies, or any deployment manifest (Helm/compose) being
  rendered. File-permission and wrapped-key checks need a real filesystem layout
  and are not generated.

## Where the pieces are

| Piece | Location |
|---|---|
| Checker (P1, P5, P6, P8 by request) | `server/http/config_posture_checker_test.go` |
| Generator from the real structs | `server/http/config_posture_gen_test.go` |
| Oracle, fuzz target, red proofs, survey | `server/http/config_posture_oracle_test.go` |
| P2/P3/P10 pure-function oracle (pre-existing) | `server/config_posture_fuzz_test.go` (`FuzzConfigSecurityPosture`) |
| Environment form vs file form | `internal/config/config_env_file_differential_test.go` |

`KPOSTURE_SEEDS=<n>` widens the seeded population (default 150).

## Switches not covered

Posture is judged against `InsecureSettingsRegistry`; a registry entry is "in
effect" by default when its key is absent (for example an empty metrics token, or
`security.require_transport_tls` unset). The oracle therefore accepts those weak
defaults as relaxed-by-registry and reports how often the weak state came from a
default rather than a written key. It does not judge whether a given default
ought to be refused.
Not covered at all: `security.recover_admin.*` and the bootstrap route (P9), key
providers and KMS settings (P7), SSO/SAML provider switches, SIEM/webhook/notify
transport switches, database TLS settings, and anything that needs a real file or
a live database.
