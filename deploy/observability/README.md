# Keyorix observability kit

| File | What it is |
|---|---|
| [prometheus-alerts.yaml](prometheus-alerts.yaml) | Alert rules (`groups:`) across availability, audit, database, security, encryption, HA, background jobs and admission |
| [runbook.md](runbook.md) | One section per alert: what it means, what to check, what to do. Every alert's `runbook_url` points here |
| [grafana-dashboard.json](grafana-dashboard.json) | Grafana dashboard (import it; it asks for a Prometheus data source) |

The metrics themselves are documented in [docs/operations/metrics.md](../../docs/operations/metrics.md),
generated from the code.

## Scraping

Two scrape jobs. Most alerts only need the first.

```yaml
scrape_configs:
  - job_name: keyorix
    metrics_path: /metrics
    # If server.http.metrics_token is set:
    # authorization: { type: Bearer, credentials_file: /etc/prometheus/keyorix-metrics-token }
    static_configs: [{ targets: ["keyorix.internal:8080"] }]

  # Audit-verification health and scheduler last-success times. These are NOT served on
  # /metrics: they would tell an anonymous reader when an integrity check last ran and
  # whether it found a break. Needs a token whose holder has system.write.
  - job_name: keyorix-protected
    metrics_path: /api/v1/admin/scheduler-metrics
    authorization: { type: Bearer, credentials_file: /etc/prometheus/keyorix-admin-token }
    static_configs: [{ targets: ["keyorix.internal:8080"] }]
```

The five audit-verification alerts (`KeyorixAuditChainBreakRecorded`, `KeyorixAuditVerifyStateDiscontinuity`,
`KeyorixAuditVerifyStateRejected`, `KeyorixAuditVerifyStale`, `KeyorixAuditVerifyNeverPassed`) and the dashboard panels that say "needs the
keyorix-protected scrape job" depend on the second job. Without it
`KeyorixAuditVerifyNeverPassed` fires after two days, which is the intended signal.
`KeyorixAuditOwedPending` and the owed-audit age and unreadable alerts
(`KeyorixAuditOwedOldestPendingWarn`, `KeyorixAuditOwedOldestPendingCritical`,
`KeyorixAuditOwedMetricUnreadable`) also read the second job; without it they can never fire.

### Owed-audit age thresholds

`keyorix_audit_owed_oldest_pending_age_seconds` is the age of the oldest owed audit row (0 when
none). Defaults, as literals in the `expr` of each rule, in seconds:

| Alert | Severity | Default | Edit |
|---|---|---|---|
| `KeyorixAuditOwedOldestPendingWarn` | warning | `> 3600` (1 hour) | the number in its `expr` |
| `KeyorixAuditOwedOldestPendingCritical` | critical | `> 86400` (24 hours) | the number in its `expr` |

`TestAlertRules_OwedAgeThresholdsArePinned` (`internal/metricsdoc`) reads these numbers from the rule
file and compares them with a table, so changing one is a visible diff in that test as well.

Each also waits `for: 5m`. Keep warn below critical. The critical alert fires together with the
warning; route by severity or inhibit the warning with the critical in Alertmanager. The gauge
answers NaN, never 0, when the database cannot be read; `KeyorixAuditOwedMetricUnreadable` fires
on the scrape-error counter then (the thresholds do not apply).

The posture and tamper series are on the second job for the same reason: `keyorix_encryption_state`,
`keyorix_encryption_kek_provider_info`, `keyorix_encryption_operation_failures_total`,
`keyorix_encryption_kek_provider_downgrades_total`, `keyorix_audit_write_failures_total`,
`keyorix_auth_budget_rejections_total` and `keyorix_single_writer_unattributed_bumps_total`.
`KeyorixEncryptionDisabled`, `KeyorixEncryptionNotReady`, `KeyorixDecryptFailures`,
`KeyorixKEKProviderDowngrade`, `KeyorixAuditWriteFailures`, `KeyorixLoginBruteForce` and
`KeyorixSingleWriterUnattributedWrites` can never fire without it, so a Prometheus that only scrapes
`/metrics` stops seeing these signals after this change. Series names are unchanged.

`/metrics` is unauthenticated by default and must stay inside your network perimeter.

### Admission alerts

Only when `server.admission.enabled` is true (ADR-142); with the limit off the `keyorix_admission_*`
series have no samples and none of these rules fires. A refused request is answered `503` with
`Retry-After` (gRPC `Unavailable` with a `retry-after` trailer) and runs no handler, so a retry is safe:
that is the designed overload answer, not a fault. The container journey for the limiter is still
pending e2e VM. Thresholds are starting points, as literals in each `expr`. The dashboard row
"Admission" shows in flight against the limit, waiting, refused by class and reason, and wait time.

**`KeyorixAdmissionRefusing`** (warning, `for: 10m`). Refusals of `normal` or `export` requests above 0.1 per
second per class. Config: `server.admission.max_in_flight`, `server.admission.export_max_in_flight`,
`server.admission.retry_after_seconds` (`docs/configuration.d/server__admission__*.md`). Safe first action:
find the slow dependency or add a replica; do not raise the limit past what the database serves.

**`KeyorixAdmissionQueueFull`** (warning, `for: 5m`). Refusals with `reason="queue_full"`: the wait queue is at
`server.admission.max_waiting`. No metric exports that cap, so the rule reads the refusal it causes. Config:
`server.admission.max_waiting`, `server.admission.max_wait`, `server.admission.max_in_flight`. Safe first
action: check whether in flight is at the limit (slow or undersized) before changing the queue.

**`KeyorixAdmissionSaturated`** (warning, `for: 15m`). `normal` plus `export` in flight equals the `normal`
limit, so the limiter is the bottleneck even if nothing is refused yet. Config:
`server.admission.max_in_flight`, `server.admission.export_max_in_flight`. Safe first action: find out why
requests are slow before changing a limit.

**`KeyorixAdmissionExemptClassRefused`** (critical, no `for:`). A refusal was counted with a class other than
`normal` or `export`. Narrowing and emergency requests are never refused by the admission limit and take no
slot, however full it is, so an operator can always revoke access or use break-glass on an overloaded server
(`INV-HTTP-admission-narrowing-emergency-never-refused`). The limiter cannot write such a series while that
holds, so this is a tripwire for a broken invariant, not a load alert, and there is no knob. Safe first
action: see the runbook section.

`TestAdmissionMetrics_ReferencedNamesAreRegisteredInAdmission` (`internal/metricsdoc`) fails when an alert or
dashboard query names a `keyorix_admission_*` series that `internal/admission` does not register.

## Using the rules

Prometheus: add the file under `rule_files:`. Prometheus Operator: put the `groups:` list under
`spec.groups` of a `PrometheusRule`. Edit the `up{job="keyorix"}` selector if your job is named
differently. Thresholds are starting points, not tuned values.

## Validating

`internal/metricsdoc` (run by `go test ./internal/metricsdoc`) checks the YAML structure and that every
`keyorix_*` metric and label used in the rules and the dashboard exists in the code, that each alert has a
severity, summary, description and a `runbook_url` that matches a section in `runbook.md`, and that the
dashboard's panels do not overlap and chart the operator-critical metrics. If `promtool` is on `PATH` the same
test also runs `promtool check rules`; run it yourself with:

```
promtool check rules deploy/observability/prometheus-alerts.yaml
```

`TestAlertRules_FileCheckIsGreenAndWatchedRed` runs the same checks on text, so it also proves they fail
on a copy of the file with a misspelt metric, a missing severity or an alert with neither `runbook_url`
nor `description`. A recording rule (`record:`) defined in the file may be used by other rules; one that
reuses a registered metric's name is rejected.

Not checked by tests: that the PromQL evaluates the way the description says.
