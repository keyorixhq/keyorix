# Prometheus metrics reference

<!-- GENERATED FILE: do not edit by hand.
     Regenerate: go test ./internal/metricsdoc -run TestMetricsDocIsCurrent -update
     Source of truth: the promauto/prometheus definitions in the Go code. -->

Every metric the server and the Kubernetes operator define, generated from the code. A test fails if a metric is added, renamed or relabelled without regenerating this file, and another fails if a label is not on the bounded-label list below.

Go runtime (`go_*`) and process (`process_*`) metrics from the default collectors are also served on `/metrics`; `go_info` and `process_start_time_seconds` are deliberately suppressed. Series for a labelled metric appear only after its first observation, so a missing series can mean "never happened"; use `absent()` only on metrics documented as pre-registered.

## Server: public `/metrics`

Served at: server `GET /metrics` (unauthenticated; keep inside your perimeter)

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `keyorix_account_state_unrecognized_total` | counter | - | Count of AccountLoginBlocked calls against a blank or unrecognized users.account_state value, failed closed. |
| `keyorix_admission_exempt_total` | counter | `transport`, `class` | Narrowing and emergency requests that went around the admission limit, by transport (http\|grpc) and class (narrowing\|emergency). |
| `keyorix_admission_in_flight` | gauge | `class` | Requests this replica works on now, by admission class (normal\|export\|narrowing\|emergency); narrowing and emergency take no slot. |
| `keyorix_admission_limit` | gauge | `class` | Configured admission limit by class (normal = server.admission.max_in_flight, export = the export sub-limit); absent while the limit is off. |
| `keyorix_admission_refused_total` | counter | `transport`, `class`, `reason` | Requests refused by the admission limit (HTTP 503 Overloaded / gRPC Unavailable), by transport (http\|grpc), class (normal\|export) and reason (timeout\|queue_full). |
| `keyorix_admission_wait_seconds` | histogram | `outcome` | How long a request waited for an admission slot, by outcome (admitted\|refused). |
| `keyorix_admission_waiting` | gauge | - | Requests waiting for an admission slot now. |
| `keyorix_advisory_lock_lost_total` | counter | `lock` | PostgreSQL advisory locks found lost while held (their connection died), by lock: presence, admin_exclusive, single_writer, key_init, named, scheduler, bootstrap, audit_checkpoint, audit_index_build, other. |
| `keyorix_audit_flusher_batch_size` | summary | - | Number of audit-chain entries committed per batch flush. |
| `keyorix_audit_flusher_flushes_total` | counter | - | Audit-chain batch-commit flushes (one per transaction/fsync, covering 1-N queued entries each). |
| `keyorix_audit_flusher_pipelined_batches_total` | counter | - | Audit-chain batches sent while the previous batch was still in flight (pipelined commits). |
| `keyorix_audit_group_commit_wait_seconds` | histogram | - | Time an audit event waited in the group-commit queue (including the linger window) before its batch began committing. |
| `keyorix_audit_wal_sync_failures_total` | counter | - | Failed fsyncs of the SQLite -wal file by the audit_sync_interval task, stalls included; three in a row, or one stall, move audit to strict until restart. |
| `keyorix_audit_wal_sync_stalls_total` | counter | - | Fsyncs of the SQLite -wal file by the audit_sync_interval task that did not return within three intervals; each moves audit to strict until restart. |
| `keyorix_audit_wal_syncs_total` | counter | - | Successful fsyncs of the SQLite -wal file by the audit_sync_interval task (audit_durability standard on SQLite only). |
| `keyorix_audit_write_duration_seconds` | histogram | - | End-to-end latency of an audit event append (LogAuditEvent*), including group-commit queueing, whether it succeeded or failed. |
| `keyorix_auth_rate_limit_fallback_total` | counter | `budget` | Count of auth rate-limit operations that fell back to the in-memory limiter because the budget's storage failed. |
| `keyorix_best_effort_failures_total` | counter | `step` | Panics or returned errors from a best-effort step that runs after a commit, by step name. Never counts the primary operation -- only the best-effort step that followed it. |
| `keyorix_breakglass_degraded_activations_total` | counter | - | Count of break-glass activations committed while the audit log refused their rows (recorded as owed, short expiry, review mandatory). |
| `keyorix_db_pool_connections` | gauge | `pool`, `state` | Open database connections in a pool, by pool and state (in_use\|idle). in_use close to keyorix_db_pool_max_connections means callers are queueing for a connection. |
| `keyorix_db_pool_max_connections` | gauge | `pool` | Configured maximum open connections of a pool (0 = unlimited). |
| `keyorix_db_pool_too_many_clients_total` | counter | - | Connection attempts PostgreSQL refused with SQLSTATE 53300 (too many clients): the replicas' pools together exceed max_connections minus superuser_reserved_connections. Any increase means requests that needed a new connection are failing; each is answered 503 storage_unavailable (gRPC Unavailable) on every path; see docs/SIZING.md, PostgreSQL connection budget for multiple replicas. |
| `keyorix_db_pool_wait_seconds_total` | counter | `pool` | Total time callers spent waiting for a free connection in a pool; rate() of it is the average number of goroutines blocked on the pool. |
| `keyorix_db_pool_wait_total` | counter | `pool` | Number of times a caller had to wait for a free connection in a pool. |
| `keyorix_grpc_request_duration_seconds_total` | counter | - | Cumulative gRPC unary handler time in seconds; divide its rate by the request rate for average latency. |
| `keyorix_grpc_requests_total` | counter | `status` | Total gRPC unary requests, by outcome (success or error). |
| `keyorix_http_request_duration_seconds` | histogram | `method`, `route` | HTTP request latency in seconds, by method and matched route. |
| `keyorix_http_requests_total` | counter | `method`, `route`, `status` | Total HTTP requests, by method, matched route, and status code. |
| `keyorix_notify_deliveries_total` | counter | `channel`, `outcome` | Notification deliveries by channel and terminal outcome (delivered\|failed\|dropped). |
| `keyorix_notify_delivery_retries_total` | counter | `channel` | Notification deliveries retried after a transient failure, by channel. |
| `keyorix_proxy_peer_refused_total` | counter | `listener` | Connections a cleartext listener (http\|grpc) closed in proxy mode (server.certificates.source: proxy, ADR-126 2.7) because the peer is neither loopback nor in server.http.trusted_proxies. Any increase means a client reached the server around its TLS-terminating proxy, or trusted_proxies misses a proxy address. |
| `keyorix_rate_limit_rejections_total` | counter | `limiter` | Requests refused by a rate limiter (HTTP 429 / gRPC ResourceExhausted), by limiter (principal\|token_auth_failure\|grpc_principal\|grpc_token_auth_failure). |
| `keyorix_role_permission_generation_tamper_total` | counter | `reason` | Times the role-permission generation triggers or the system_metadata row they write were found changed and every replica's permission cache was invalidated. reason: tamper (changed outside a release; restored) or newer_definition (a newer release's definition during a rolling upgrade; left in place). |
| `keyorix_scheduler_run_duration_seconds` | histogram | `scheduler` | Duration of scheduler ticks that actually ran (success or failure), by scheduler name. |
| `keyorix_scheduler_runs_total` | counter | `scheduler`, `outcome` | Background scheduler ticks, by scheduler name and outcome (success\|failure\|skipped). |
| `keyorix_secret_node_cache_epoch_tamper_total` | counter | `reason` | Times the secret_nodes cache-epoch trigger was found changed and every replica's secret metadata cache was invalidated. reason: tamper (changed outside a release; restored) or newer_definition (a newer release's definition during a rolling upgrade; left in place). |
| `keyorix_secret_schedule_unenforceable_total` | counter | - | Secret reads refused because the secret's stored access schedule cannot be evaluated (unknown time zone, malformed allowed_days, or hours outside what the API accepts); access fails closed. Any increase means a schedule to set again or delete; the log line names the secret node id and the cause. |
| `keyorix_siem_forward_retries_total` | counter | - | SIEM audit-event forwards retried after a transient failure. |
| `keyorix_siem_forwards_total` | counter | `outcome` | SIEM audit-event forwards by terminal outcome (delivered\|failed\|dropped\|spool_corrupt). |
| `keyorix_single_writer_enabled` | gauge | - | 1 when storage.database.single_writer is on for this process, else 0. |
| `keyorix_single_writer_last_poll_age_seconds` | gauge | - | Seconds since the guard's last successful epoch poll; approaching the lease length means the guard is about to leave authoritative. |
| `keyorix_single_writer_state` | gauge | `state` | single_writer guard state, one series per state (settling\|authoritative\|confirming) with value 1 for the current one. Only authoritative lets caches skip confirming reads; confirming means the lease lapsed or polls are failing. |
| `keyorix_tls_certificate_not_after_timestamp_seconds` | gauge | `listener` | Unix time at which the TLS certificate served by a listener (http\|grpc) expires. Alert on this minus time() before it reaches zero; a renewed file is picked up by new handshakes within about 30 seconds (the cert and key contents are compared, so a replacement that keeps the old file time is picked up too). |
| `keyorix_tls_handshakes_total` | counter | `listener`, `group` | Completed TLS handshakes by listener (http\|grpc) and the key-exchange group negotiated (X25519MLKEM768 is the post-quantum hybrid; X25519/P-256/... are classical; none = no ECDHE group, e.g. a TLS 1.2 RSA key exchange). Counts a connection when its handshake finishes; a resumed session counts again. |

## Server: authenticated-only (`/api/v1/admin/scheduler-metrics`)

Served at: server `GET /api/v1/admin/scheduler-metrics` (needs `system.write`; NOT on `/metrics`): metrics that would reveal security-job timing or integrity-check results to an anonymous reader

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `keyorix_audit_anchor_publication_failures_total` | counter | - | Audit checkpoints this process could not publish to audit.anchor_publication.dir (ADR-127 A1.2: full disk, unmounted volume, permissions). The checkpoint stands and audit writes continue; audit verify reports not_proven until a publication succeeds. Alert on any increase. |
| `keyorix_audit_checkpoint_truncation_refused_total` | counter | - | Deprecated alias of keyorix_audit_verify_state_truncation_refused_total, removed in the next release. Despite the name it counts only refusals by the signed audit verification state, not every truncation refusal. |
| `keyorix_audit_owed_failures_total` | counter | - | Owed audit rows (every owed revocation, e.g. a plain secret suspend) the audit log refused when they were due, per process. The action itself still took effect. Each one is either pending for the backfill or logged as lost (SECURITY log line naming the user and secret). |
| `keyorix_audit_owed_metric_scrape_errors_total` | counter | - | Scrape-time reads of the owed audit table (for keyorix_audit_owed_pending and keyorix_audit_owed_oldest_pending_age_seconds) that failed or timed out, per process. The gauges answer NaN meanwhile, never a stale or zero value. |
| `keyorix_audit_owed_oldest_pending_age_seconds` | gauge | - | Age in seconds of the oldest owed audit row still not backfilled (0 when none is pending, so 0 is normal). The count alone cannot tell a delayed row from a stuck one; this can. NaN means the age could not be read (see keyorix_audit_owed_metric_scrape_errors_total), never 0. Cluster-wide; warn above 1 hour, critical above 24 hours. |
| `keyorix_audit_owed_pending` | gauge | - | Number of owed audit rows (every owed revocation, not only suspend and degraded break-glass) not yet backfilled (the audit log refused the write after the action took effect). 0 is normal; NaN means the count could not be read. Cluster-wide; alert when above 0 for 10 minutes. |
| `keyorix_audit_verify_failure_recorded` | gauge | - | 1 while a sticky audit-chain verification failure (a detected break) is recorded; it clears only after a passing full verification. NaN until this process has read the state. Page on 1. |
| `keyorix_audit_verify_last_success_timestamp_seconds` | gauge | `check` | Unix time of the last audit-chain verification that passed, by check (tail = latest-checkpoint tail check; full = complete rolling or background re-walk). Absent until one has passed. |
| `keyorix_audit_verify_seal_records` | gauge | `kind` | Authenticated audit seal records, by kind: loss (an accepted loss, admin audit accept-loss; the chain reads sealed) and repair (a row modified after it was written and restored to its certified original; the chain reads repaired), and restart (a segment restart, ADR-134; the chain reads restarted). Any non-zero value means the chain is never reported valid. Absent until this process has authenticated the seal record. |
| `keyorix_audit_verify_state_discontinuities_total` | counter | - | Audit verification state discontinuities this process detected and recorded (each also appends a system.audit_verification_state_discontinuity event). Page on any increase. |
| `keyorix_audit_verify_state_discontinuity` | gauge | - | 1 while a sticky audit verification state discontinuity is recorded: the persisted state was deleted, garbled, signed under another key epoch, claimed rows past the chain head or predated a recorded break, so continuity with earlier verifications is lost. No verification clears it; keyorix_audit_verify_failure_recorded is 1 too. NaN until this process has read the state. Page on 1. |
| `keyorix_audit_verify_state_rejected` | gauge | - | 1 while the persisted verification state was found untrusted (bad signature, replayed or rolled back) and the status is therefore not_proven; it clears after a passing full verification. NaN until this process has read the state. |
| `keyorix_audit_verify_state_truncation_refused_total` | counter | - | Checkpoint writes refused because the signed audit verification state, still authentic under the current key, proves the chain was truncated (a relabelled key_version cannot re-baseline it). Does not count refusals for a chain below the high-water mark. Page on any increase. |
| `keyorix_audit_write_failures_total` | counter | - | Audit event appends that returned an error to the caller (the audited mutation may already have committed). |
| `keyorix_auth_budget_rejections_total` | counter | `budget` | Authentication budget checks that answered limited (login, password reset, SSO begin, account lockout), by budget. A rising rate is brute-force pressure or a misbehaving client. |
| `keyorix_encryption_kek_provider_downgrades_total` | counter | - | Times a configured KEK fallback chain actually fell back to a weaker provider at runtime. |
| `keyorix_encryption_kek_provider_info` | gauge | `provider` | Configured KEK source (password\|file\|env\|exec\|shamir\|tpm\|aws-kms\|gcp-kms\|azure-kms\|other); always 1. |
| `keyorix_encryption_operation_failures_total` | counter | `op` | Secret encrypt/decrypt operations that returned an error (including a service that was not initialised), by op (encrypt\|decrypt). Decrypt failures after a restore or key change mean the wrong key or corrupt rows. |
| `keyorix_encryption_state` | gauge | `state` | Encryption service state, one series per state (disabled\|uninitialized\|ready) with value 1 for the current one. disabled means secrets are stored as plaintext. |
| `keyorix_scheduler_last_run_timestamp_seconds` | gauge | `scheduler` | Unix time of the last tick that actually ran (success or failure; not a skip), by scheduler name. |
| `keyorix_scheduler_last_success_timestamp_seconds` | gauge | `scheduler` | Unix time of the last successful tick, by scheduler name. |
| `keyorix_single_writer_unattributed_bumps_total` | counter | - | Write-epoch changes no in-process write accounted for; a non-zero value means something else wrote to the fenced tables. |
| `keyorix_sqlite_integrity_check_duration_seconds` | gauge | - | How long the last periodic SQLite integrity check took, pre-read included. Absent until the first check has run. |
| `keyorix_sqlite_integrity_check_last_result` | gauge | `outcome` | Outcome of the last finished periodic SQLite integrity check, one series per outcome (passed\|damaged\|gave_up\|error) with value 1 for the last one. Absent until the first check has run. |
| `keyorix_sqlite_integrity_check_last_run_timestamp_seconds` | gauge | - | Unix time the last periodic SQLite integrity check ended. Absent until the first check has run. |

## Operator

Served at: operator manager metrics endpoint (controller-runtime registry)

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `keyorix_operator_access_denied_total` | counter | - | KeyorixSecret reconciles where a value read was refused with HTTP 403 and no recognised reason (from Keyorix or anything in front of it); the target Secret was kept untouched. |
| `keyorix_operator_auth_failures_total` | counter | - | KeyorixSecret reconciles where Keyorix rejected the operator's own credential (HTTP 401); the target Secret was kept untouched. |
| `keyorix_operator_fetch_errors_total` | counter | `reason` | KeyorixSecret reconciles where Keyorix could not answer a value read (reason=unreachable\|timeout\|server_error); the target Secret was kept untouched. |
| `keyorix_operator_mass_revocation_suspected_total` | counter | - | KeyorixSecret reconciles where the mass-revocation circuit breaker withheld a confirmed-gone/revoked wipe pending an explicit keyorix.io/confirm-prune ack. |
| `keyorix_operator_source_secrets` | gauge | `state` | KeyorixSecrets that currently reference a suspended, expired or soon-to-expire Keyorix secret, by state. |

## Label cardinality

Every label used above and why its values are bounded. Secret names, paths, user ids and other unbounded values must never be labels.

| Label | Why bounded |
|---|---|
| `budget` | name of a built-in auth rate-limit budget (fixed set in internal/core) |
| `channel` | notification channel type (webhook/email/slack/... fixed set) |
| `check` | closed set: tail, full (audit verification kinds) |
| `class` | closed set of ADR-142 admission classes (admission.Class: normal, export, narrowing, emergency) |
| `group` | closed set: TLS key-exchange group mapped by tlsmetrics.GroupName (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521, none, other) |
| `kind` | closed set: loss, repair (audit seal record kinds) |
| `limiter` | closed set of rate limiters (ratelimitmetrics.Limiter: principal, token_auth_failure, grpc_principal, grpc_token_auth_failure) |
| `listener` | closed set: http, grpc (tlsmetrics.HTTP / tlsmetrics.GRPC) |
| `lock` | closed set of advisory-lock kinds (config.lockLossKinds plus `other`), listed in the metric help |
| `method` | HTTP method collapsed to the 9 RFC verbs plus `other` (middleware.normalizeMethod) |
| `op` | closed set: encrypt, decrypt |
| `outcome` | closed enum documented in the metric help (success/failure/skipped, delivered/failed/dropped, ...) |
| `pool` | fixed names of the database pools (request, scheduler_lock, named_lock; storage/db_pool_metrics.go) |
| `provider` | KEK provider type normalised to the 9 known provider names plus `other` (encryption.providerLabel) |
| `reason` | closed enum documented in the metric help (unreachable/timeout/server_error, admission timeout/queue_full) |
| `route` | chi route pattern (`/api/v1/secrets/{id}`), never the raw path; unmatched requests share `unmatched` |
| `scheduler` | name of a built-in background job (fixed set registered in server startup) |
| `state` | closed enum: source states (suspended/expired/expiring), pool connection state (in_use/idle), single_writer guard state (settling/authoritative/confirming), encryption state (disabled/uninitialized/ready) |
| `status` | HTTP status code (a few dozen values) or gRPC `success`/`error` |
| `step` | string literal at each besteffort.Run call site (fixed set in source) |
| `transport` | closed set: http, grpc (admission.Transport) |
