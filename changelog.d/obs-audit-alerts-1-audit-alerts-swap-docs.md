### Added
- **Two audit alerts (OBS-AUDIT-ALERTS-1).** `KeyorixAuditCheckpointTruncationRefused` (critical) fires on a checkpoint refused because the signed verification state proves the chain was truncated, and `KeyorixAuditAnchorPublicationFailing` (warning) on a checkpoint that could not be published to `audit.anchor_publication.dir`. Both are in `deploy/observability/prometheus-alerts.yaml` with a `runbook.md` section naming the `keyorix-server admin` commands to run. The verification-state-rejected alert already existed (`KeyorixAuditVerifyStateRejected`).

### Deprecated
- **`keyorix_audit_checkpoint_truncation_refused_total` is renamed `keyorix_audit_verify_state_truncation_refused_total`.** The old name claimed every truncation refusal, but the counter only counts the refusal by the signed verification state; a chain found below the high-water mark is not counted. Both names are incremented for this release; the old one is removed in the next. Move dashboards and alerts to the new name.

### Documentation
- `docs/SECURITY.md` gains a "Host swap control" section (swap off or encrypted swap on a systemd install, why `mlockall` was removed, how to check with `swapon --show`), linked from the hardening guide, as ADR-100 says it should be.

### Testing
- `internal/metricsdoc` checks that every alert has its runbook section and anchor, that every audit signal metric is read by an alert and that no alert uses the deprecated metric name; each check is run against a mutated copy of the shipped rule file and runbook and must report it.
