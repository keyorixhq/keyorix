# Keyorix alert runbook

One section per alert in [prometheus-alerts.yaml](prometheus-alerts.yaml); each alert's
`runbook_url` points at the heading with its name. Metric meanings are in
[docs/operations/metrics.md](../../docs/operations/metrics.md). Commands are
`keyorix-server admin <cmd> --config <path>` run on the server host (or in its container).

Every section has the same shape: what it means, what to check first, and what to do.

---

## KeyorixDown

**Means.** Prometheus cannot scrape the server.
**Check.** Is the process running? Does `GET /health` answer? If the process is up, did `/metrics`
start requiring a token (`server.http.metrics_token`) that the scrape job lacks (it then returns 401)?
**Do.** Restart a dead process and read its last log lines for the reason. For a token mismatch,
fix the scrape job's `authorization`.

## KeyorixHighErrorRate

**Means.** More than 5% of requests over 5 minutes returned 5xx.
**Check.** `sum by (route, status) (rate(keyorix_http_requests_total{status=~"5.."}[5m]))` shows
which route. Then the other alerts: a database pool at its limit (KeyorixDBPoolSaturated), audit
writes failing (KeyorixAuditWriteFailures) or the database being unreachable (`GET /readyz` returns 503).
**Do.** Fix the dependency named by the log line carrying the same `request_id` (JSON logs:
see [docs/operations/logging.md](../../docs/operations/logging.md)).

## KeyorixHighLatency

**Means.** p99 request latency above 2s for 10 minutes.
**Check.** Group the latency histogram by `route`. If every route is slow, look at
KeyorixDBPoolSaturated / KeyorixDBPoolWaiting and KeyorixAuditWriteSlow, since each secret read waits for
its audit append.
**Do.** Size the database pool (`storage.database.max_open_conns`) or fix the slow dependency.

## KeyorixAuditWriteFailures

**Means.** An audit append returned an error to the caller. The audited operation may already have
committed, so there can be an audit gap. The server log has a `SECURITY: failed to persist audit event`
line with the event type and the `request_id`.
**Check.** Database reachability and disk space; the error text in that log line.
**Do.** Restore the database, then run `keyorix-server admin verify-audit` to confirm the chain
is intact. Operations whose audit append failed in the window are the ones to review by request id.

## KeyorixAuditWriteSlow

**Means.** p99 audit append latency above 1s for 10 minutes.
**Check.** `keyorix_audit_group_commit_wait_seconds` (queueing) against
`keyorix_audit_write_duration_seconds` (end to end): if the wait is most of it, the flusher is the
bottleneck; if not, the commit (disk sync) is slow.
**Do.** Check disk latency on the database volume. On PostgreSQL the audit durability level
(`storage.database.audit_durability`, [fast-audit-mode spec](../../docs/specs/fast-audit-mode.md)) trades
sync cost for crash safety; change it only as that document describes.

## KeyorixAuditGroupCommitBacklog

**Means.** p95 queue time before an audit batch commits above 0.5s for 10 minutes.
**Check.** Write rate (`keyorix_http_requests_total`), the batch size
(`keyorix_audit_flusher_batch_size`) and database write latency.
**Do.** As KeyorixAuditWriteSlow. Sustained backlog means the database cannot absorb the write rate.

## KeyorixAuditOwedPending

**Means.** An action took effect (a plain secret suspend, whose revocation is never blocked by
the audit log, or a degraded break-glass activation) but its audit row was refused, and the owed
row (suspend or degraded break-glass) is still waiting in the backfill queue. The gauge is the cluster-wide count and is served only on the authenticated
`keyorix-protected` scrape job. It should be 0; the backfill runs every minute, so above 0 for
10 minutes means the audit log is still refusing writes or a queued row cannot be written.
**Check.** `GET /api/v1/system/info` (system.write) shows `security.audit_owed` with the pending
count and this process's failure count. Search the server log for `SECURITY: audit event
"secret.suspended" could not be written` (queued, with the pending id) and for `Audit backfill`
lines. Also look at KeyorixAuditWriteFailures: the same cause usually fires it. A log line saying
the event is **NOT queued for backfill** means even the owed-row record could not be written; that
row is not coming back by itself.
**Do.** Fix whatever makes audit writes fail (database health, disk, locks). The backfill then
writes each row once, marked as recorded late, and the gauge returns to 0. A `NOT queued` line
needs a manual record of that suspension by an operator. A row logged as undecodable stays
pending and visible: keep it, do not delete rows from `pending_audit_events` by hand, and
escalate.

## KeyorixAuditOwedOldestPendingWarn

**Means.** The oldest owed audit row (see KeyorixAuditOwedPending) has been waiting more than
1 hour. The backfill runs every minute, so a row this old is not merely delayed: the backfill is
not running, or the audit log is still refusing the row. The gauge is
`keyorix_audit_owed_oldest_pending_age_seconds`, cluster-wide, from the `keyorix-protected` job.
**Check.** Same as KeyorixAuditOwedPending: `GET /api/v1/system/info` for the pending count,
`Audit backfill` and `SECURITY:` lines in the server log, KeyorixAuditWriteFailures. Also check
that the `audit_owed_backfill` job is running (`keyorix_scheduler_last_success_timestamp_seconds`,
KeyorixSchedulerFailing): a replica set whose scheduler is down never drains the queue. The row's `last_error` in
`pending_audit_events` (read-only) says why the last attempt failed.
**Do.** As KeyorixAuditOwedPending. Do not delete or edit rows in `pending_audit_events`.

## KeyorixAuditOwedOldestPendingCritical

**Means.** The oldest owed audit row has waited more than 24 hours: the audit record of a
revocation or break-glass activation is a day late and nothing is bringing it in.
**Check.** As KeyorixAuditOwedOldestPendingWarn. Then check for a row that cannot be written at
all: an `undecodable` or repeating `last_error` in the log, and the attempts count.
**Do.** Treat it as an open audit gap: escalate to your incident process, fix the cause, let the
backfill write the row, and note the late record in your incident log. The row, once written,
says when it really happened. A row that cannot be written needs a manual record by an operator.

## KeyorixAuditOwedMetricUnreadable

**Means.** For 15 minutes at least one replica could not read `pending_audit_events` when it was
scraped (database unreachable, or the read ran past 3 seconds). The count and age gauges answer
NaN in that case (never 0), so KeyorixAuditOwedPending and the two age alerts cannot fire: you
are blind to the owed-audit queue, and during an audit outage that is exactly when it matters.
**Check.** Database health and connectivity from the replica (KeyorixDown,
KeyorixDBPoolSaturated), the server log for the failing read, and
`keyorix_audit_owed_metric_scrape_errors_total` per instance to see which replica.
**Do.** Restore database access. Once the metric reads again, the owed-audit alerts evaluate
the real queue; check them straight away, an outage long enough to fire this one may have left
rows owed.

## KeyorixAuditChainBreakRecorded

**Means.** A verification detected a break in the tamper-evident audit chain. This is a possible
integrity incident, not an operational blip.
**Check.** Do not clear it. Run `keyorix-server admin verify-audit` to see the first broken id and
reason. Compare against backups and the SIEM copy (`keyorix_siem_forwards_total`) of the same events.
**Do.** Follow your incident process. The flag clears only after a passing full verification, so
it keeps alerting until the cause is understood. Design:
[audit incremental verification](../../docs/specs/audit-incremental-verification.md).

## KeyorixSQLiteIntegrityCheckFailed

**Means.** The periodic check (`storage.database.integrity_check_interval`) ran SQLite's
`PRAGMA integrity_check` table by table and a table or one of its indexes answered with damage.
The server keeps running; secrets in undamaged pages are still served.
**Check.** The server log line `ERROR: SQLite integrity check FAILED in table ...` names the table
and SQLite's first lines. `keyorix-server admin validate --integrity-only` runs the whole-database
check next to the running server.
**Do.** Stop writing if you can: stop the server. Keep a copy of the file with its `-wal` and
`-shm` before changing anything, then restore from a backup (`keyorix-server admin restore`) and
check it with `admin validate`. Do not run VACUUM or REINDEX first: they rewrite the file and can
destroy what the copy would have kept.

## KeyorixSQLiteIntegrityCheckIncomplete

**Means.** The last periodic SQLite integrity check gave up or could not run. It is not a pass.
**Check.** The server log says why: `gave up ... the WAL grew by more than ...` (writes piled up
behind the check's read) or `could not run: ...`.
**Do.** For a give-up, run `keyorix-server admin validate --integrity-only` in a quiet period, or
wait for the next interval. For an error, fix the cause the log names (file permissions, disk).

## KeyorixAuditVerifyStateDiscontinuity

**Means.** The persisted audit verification state was deleted, garbled, signed under another key
epoch, claimed rows past the chain head, or was an older row put back over a recorded break. That
state held the proof of what was certified, so the server cannot say whether rows were lost before
this point. `keyorix_audit_verify_failure_recorded` is 1 too (KeyorixAuditChainBreakRecorded). The flag
is sticky: no verification, `--full` included, clears it, so this alert keeps firing.
**Check.** The `system.audit_verification_state_discontinuity` audit event names the kind
(`deleted`, `garbled`, `other key epoch`, `key transition`, `past the chain head`,
`before a recorded break`). An older replica that saves the state during a rolling upgrade or after
a binary rollback no longer raises it: that state is restarted instead (KeyorixAuditVerifyStateRejected,
#3708). It still raises it when a recorded break, a discontinuity event or a newer checkpoint follows
the older replica's save, when the older replica's own load rejected the row (deleted, put back,
garbled), when the row it re-signed still carried a rejection no full verification had cleared
(fail closed), or when the deployment's newest marker event predates #3708. While an accepted loss or a
key transition exists, an older replica's save raises it as kind `seal` / `key transition` (it drops
those fields): in such deployments stop older replicas before upgrading.
**Do.** Freeze and keep evidence before touching anything, then treat it like a truncation: follow
the [audit-chain break runbook](../../docs/operator/audit-chain-break-runbook.md) (sections 2, 5, 6
and 7) and compare against an external anchor, a backup or the high-water witness file.

## KeyorixAuditVerifyStateRejected

**Means.** The stored verification state failed its signature or looked replayed or rolled back, so
the audit status is `not_proven`. The cause can be a KEK-provider migration, a database restore,
a replica of an older version saving the state during a rolling upgrade or after a rollback, or
someone editing the state row.
**Check.** An audit event `system.audit_verification_state_rejected` records the reason. An older
replica's save reads "was re-signed by an older server version after generation N placed it".
**Do.** After a known restore, migration or rolling upgrade (once every replica runs the new
version), a passing full verification (`keyorix audit verify --full`) clears it. Without a known
cause, treat it as KeyorixAuditChainBreakRecorded.

## KeyorixAuditVerifyStale

**Means.** No passing tail check for 2 days, or no passing full verification for 10 days.
**Check.** Does the server log say `Audit-checkpoint scheduler enabled` at start, and are there
`Audit checkpoint written` / `Audit rolling verification` lines each tick? A signing key is required
(encryption enabled). The metric exists only on the replica running the scheduler, so the alert
uses `max()` across replicas.
**Do.** Fix the error in the tick's log line, or enable encryption and the scheduler.

## KeyorixAuditVerifyNeverPassed

**Means.** No `keyorix_audit_verify_last_success_timestamp_seconds{check="tail"}` series for 2 days.
**Check.** Most often the `keyorix-protected` scrape job is missing or unauthorised (the series is not on
`/metrics`). Otherwise the checkpoint scheduler is off or there is no checkpoint signing key.
**Do.** Add the scrape job (bearer token with `system.write` against
`/api/v1/admin/scheduler-metrics`), or enable encryption and the checkpoint scheduler.

## KeyorixAuditCheckpointTruncationRefused

**Means.** A checkpoint write was refused because the signed verification state, still authentic
under the current key, proves the chain was truncated: fewer events remain than it certified, or
its certified head row is missing or was rewritten. A relabelled `key_version` on the checkpoint or
the high-water mark does not excuse it. The refusal is recorded as a sticky failure, so
KeyorixAuditChainBreakRecorded fires too. The counter does not cover a chain found below the
high-water mark; that refusal is returned as the checkpoint error and does not move this counter.
**Check.** The server log has a `SECURITY: audit checkpoint refused, the chain was truncated` line
with the reason. Do not restore yet: first freeze the evidence (copy the database and the host's
high-water witness file). Exporting the verification key needs the server stopped
(`keyorix-server admin audit export-checkpoint-key --output <file>`). Verify the copy against an
anchor held outside the database:
`keyorix-server admin verify-audit --db <copy> --checkpoint-key-file <file> --anchor-dir <anchor dir>`
(`--pg-dsn <copy dsn>` for a PostgreSQL copy). Exit 1 is BROKEN, 2 INDETERMINATE. Delete the key file when done.
**Do.** Treat it as a possible tamper. Follow the [audit-chain break runbook](../../docs/operator/audit-chain-break-runbook.md).
Restore from a backup that holds the missing rows if they were lost by accident. Only when the loss is
proven and accepted, `keyorix-server admin audit accept-loss` seals the gap so checkpoints resume; the chain
then reads sealed, never valid again. Do not re-run checkpoints hoping it clears.

## KeyorixAuditAnchorPublicationFailing

**Means.** The server could not write a checkpoint into `audit.anchor_publication.dir` (full disk,
a volume unmounted after the start, permissions). The checkpoint stands and audit writes continue.
Until one publication succeeds `audit verify` reports `not_proven`, and a rollback of the whole
database made while no server ran cannot be detected.
**Check.** The log has `audit anchor for checkpoint #N ... was not published to <dir>: <error>`. Check
the directory on every replica that writes checkpoints: it is mounted, writable by the server user and
has free space. A directory that reads BROKEN (emptied, or anchors from another trail) is not counted by
this alert: its log line says `not published ... while it reads BROKEN`.
**Do.** Fix the mount, space or permissions; the next checkpoint publishes and the log says
`audit anchor: publication to <dir> works again`. To confirm, run
`keyorix-server admin verify-audit --checkpoint-key-file <file> --anchor-dir <dir>` against a copy
(key file from `keyorix-server admin audit export-checkpoint-key --output <file>`, server stopped).
If the directory reads BROKEN, check the trail offline first, then copy an off-host anchor or a
`keyorix-server admin audit export-checkpoint --output <file>` file into it.

## KeyorixDBPoolSaturated

**Means.** A database pool is above 90% in use.
**Check.** Which `pool`: `request` is the API's; `scheduler_lock` and `named_lock` are small fixed pools
for advisory locks. Look for slow queries holding connections.
**Do.** For `request`, raise `storage.database.max_open_conns` if the database has headroom, or fix the slow
query. The lock pools are fixed in size by design; a saturated one means background jobs are queueing.

## KeyorixDBPoolWaiting

**Means.** Goroutines are blocked waiting for a free connection (average above 0.5 for 5 minutes).
**Check and do.** As KeyorixDBPoolSaturated; this is the symptom users feel as latency.

## KeyorixTokenAuthFailureFlood

**Means.** Callers are being refused for sending invalid tokens at over 1 request/s.
**Check.** Server access log (JSON: `status` 401/429, `remote_addr`). One source suggests guessing;
many suggest a deployed client with an expired credential.
**Do.** Block the source at the edge or rotate the credential the client is using.

## KeyorixLoginBruteForce

**Means.** The login or account-lockout budget is refusing checks at a sustained rate.
**Check.** Access log for `/auth/login` failures by `remote_addr`. A locked account is cleared with
`keyorix-server admin clear-login-lockout`.
**Do.** Block abusive sources; confirm MFA is required (`security.require_mfa`).

## KeyorixAPIRateLimited

**Means.** The per-principal request limiter is refusing callers (informational).
**Do.** If the traffic is legitimate, raise `server.http.ratelimit.requests_per_second` and `burst`.

## KeyorixEncryptionDisabled

**Means.** `storage.encryption.enabled` is false: secrets are stored as plaintext.
**Do.** Enable encryption before storing real secrets. This is acceptable only for local development.

## KeyorixEncryptionNotReady

**Means.** Encryption is enabled but the service never initialised.
**Check.** Server log for the key-provider error. For the password provider, the master passphrase source.
**Do.** Fix the key source and restart.

## KeyorixDecryptFailures

**Means.** Stored data could not be decrypted.
**Check.** Was the database restored without the matching key files, or the KEK provider or passphrase
changed? Is only one `instance` affected (a replica with different keys)?
**Do.** Restore the matching key material. Do not rotate keys until the cause is known.
`keyorix-server admin diagnose` checks key files.

## KeyorixKEKProviderDowngrade

**Means.** The KEK fallback chain actually fired: key material now comes from a weaker provider.
The server also writes an audit event for it.
**Check.** Why the primary provider failed (KMS/TPM reachability, credentials).
**Do.** Restore the primary provider and restart. Review
`storage.encryption.key_provider` fallbacks if the weaker provider should never be used.

## KeyorixTLSCertificateExpiringSoon

**Means.** The certificate served on a listener (`http` or `grpc`) expires within 14 days.
**Do.** Renew the certificate file and restart the server: certificates are loaded at start. With
`autocert`, check the ACME challenge path instead.

## KeyorixTLSCertificateExpiryImminent

**Means.** The same, within 3 days. Clients will start failing.
**Do.** As above, now.

## KeyorixSingleWriterNotAuthoritative

**Means.** `single_writer` is on but the guard is not authoritative, so caches confirm every read.
The server stays correct, only slower.
**Check.** `keyorix_single_writer_last_poll_age_seconds` approaching the lease length means polls are
failing: database connectivity. [docs/single-writer.md](../../docs/single-writer.md).
**Do.** Restore database connectivity. If the guard left authoritative because of a direct database
change, it does not resume until restart, by design.

## KeyorixSingleWriterUnattributedWrites

**Means.** The write epoch moved without any write this process made: something else wrote to the
fenced tables.
**Check.** Whether an operator made an emergency change using the documented procedure
([docs/single-writer.md](../../docs/single-writer.md)); otherwise another writer or a superuser.
**Do.** Treat an unexplained one as a security incident.

## KeyorixSchedulerFailing

**Means.** A background job's ticks have failed every hour for an hour. Ticks skipped because another
replica holds the lock are not failures.
**Check.** The server log line for that scheduler name, and
`keyorix_scheduler_runs_total{scheduler="..."}` by `outcome`.
**Do.** Fix the error in the log. Last success times are at `/api/v1/admin/scheduler-metrics`.

## KeyorixSIEMForwardFailures

**Means.** Audit events are not reaching the SIEM.
**Check.** The SIEM endpoint, credentials and the spool directory. `spool_corrupt` means spooled
files could not be read.
**Do.** Restore delivery. Undelivered events stay in the audit chain; compare chain head to the SIEM
to find the gap.

## KeyorixNotificationDeliveryFailures

**Means.** Notifications on a channel (`webhook`, `email`, `slack`, `teams`) are failing or dropped.
**Check.** The channel's endpoint or SMTP settings and the retry metric
`keyorix_notify_delivery_retries_total`.
**Do.** Fix the channel configuration.

## KeyorixBestEffortStepFailing

**Means.** A step that runs after a successful commit keeps failing (label `step`). The operation
itself succeeded; the follow-up bookkeeping did not.
**Check.** The `step` name points at the code path; the log has the error.
**Do.** Fix the underlying error (often database permissions or a full disk).

## KeyorixAdmissionRefusing

**Means.** The per-replica admission limit (`server.admission.enabled`, ADR-142) has refused `normal` or `export` requests at over 0.1 per second for 10 minutes (label `class`). A refused request got `503` with `Retry-After` (REST) or `Unavailable` with a `retry-after` trailer (gRPC), ran no handler and wrote nothing, so a retry is safe. 503 plus `Retry-After` is the designed overload answer, not a fault by itself; the alert says it has lasted. The container journey for this limit is still pending e2e VM; the behaviour described here is from the unit and router tests and a native server.
The per-reason split is on the dashboard panel "Refused by class and reason" (row "Admission").
**Check.** Whether the cause is load or slowness: on the dashboard, "Wait for a slot" near `server.admission.max_wait` with "In flight vs limit" flat at the limit means the replica is slow or undersized; a `class="export"` series only means the export sub-limit is the one that is full. Check the database pool panels (`KeyorixDBPoolSaturated`) and slow queries first: a limit that is too high lets the queue grow inside the database.
**Do.** Safe first action: nothing on the server; confirm clients honour `Retry-After` and add a replica or find the slow dependency. Knobs, all in `docs/configuration.d/`: `server.admission.max_in_flight` (`server__admission__max_in_flight.md`: pick it from the database pool and measured latency, not from the refusals), `server.admission.export_max_in_flight` (`server__admission__export_max_in_flight.md`: for `class="export"`), `server.admission.retry_after_seconds` (`server__admission__retry_after_seconds.md`: how long clients back off). Raising `max_in_flight` above what the database can serve only moves the queue into the database.

## KeyorixAdmissionQueueFull

**Means.** For 5 minutes, requests have been refused with `reason="queue_full"`: `server.admission.max_waiting` requests already wait for a slot, so new arrivals are turned away at once without waiting. This is the queue sitting at its cap (no metric exports the cap or the queue fraction; a `queue_full` refusal can only happen at the cap). The answer is the same designed `503` plus `Retry-After`, with no handler run. Container journey: pending e2e VM.
**Check.** Panel "Waiting for a slot" (`keyorix_admission_waiting`) pinned at a flat value is the cap. If it sits there with "In flight vs limit" at the limit, the limit is full and arrivals outpace completions; if the queue is full while in-flight is well below the limit, stop and look at the logs, because slots should be free.
**Do.** Safe first action: none on the server. Knobs: `server.admission.max_waiting` (`server__admission__max_waiting.md`, default `max_in_flight`: a deeper queue trades refusals for latency, bounded by `max_wait`), `server.admission.max_wait` (`server__admission__max_wait.md`, at most 5s: how long a queued request waits before `reason="timeout"`), `server.admission.max_in_flight` (`server__admission__max_in_flight.md`). Shrinking the queue turns waits into immediate refusals; that is usually the better overload behaviour.

## KeyorixAdmissionSaturated

**Means.** For 15 minutes the replica has worked on as many requests as `server.admission.max_in_flight` allows (`normal` plus `export` in flight equals `keyorix_admission_limit{class="normal"}`), so the limiter is the bottleneck. It may not be refusing anything yet; `KeyorixAdmissionRefusing` and `KeyorixAdmissionQueueFull` say when it is. Container journey: pending e2e VM.
**Check.** Whether the work is real load or stuck requests: request rate and latency panels, database pool panels, and the export sub-limit (`keyorix_admission_in_flight{class="export"}` against `keyorix_admission_limit{class="export"}`). Long exports can hold slots (an export also takes one normal slot).
**Do.** Safe first action: find out why requests are slow before changing the limit. Then either add replicas or raise `server.admission.max_in_flight` (`server__admission__max_in_flight.md`) within what the database pool allows, or lower `server.admission.export_max_in_flight` (`server__admission__export_max_in_flight.md`) so exports leave slots to other callers.

## KeyorixAdmissionExemptClassRefused

**Means.** A refusal was counted with a class other than `normal` or `export` (label `class`). Narrowing and emergency requests are never refused by the admission limit and take no slot, however full it is, so an operator can always revoke access or use break-glass on an overloaded server (`INV-HTTP-admission-narrowing-emergency-never-refused`, ADR-142 section 2). This alert is a tripwire: the limiter code cannot write such a series while the invariant holds, so if it fires the invariant is broken, whatever the load. No `for:` wait, severity critical.
It does not see a request that an emergency route refused for another reason (a handler error, a rate limit, a database failure); those are in the HTTP 5xx and 429 panels.
**Check.** The `class` label and `instance`; the access log for `503` on revoke, suspend, remove, end-impersonation or break-glass routes at the same time; the version that was deployed just before.
**Do.** Safe first action: if an operator is being refused a revocation or break-glass, use another replica or the CLI on the host, then report the incident with the `class` value and the build version: this is a defect, not a tuning problem. There is no config knob that changes it; turning `server.admission.enabled` off removes the limiter (restart), which is the mitigation while it is investigated.
