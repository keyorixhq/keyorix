### Documentation

- Compliance and security documents now state what the product does: audit events are removed only by an explicit, audited, administrator-run purge (not "never purged"); the audit hash chain is tamper-evident but unkeyed, so against a database writer detection covers rows up to the last signed checkpoint and needs an anchor held off the database host for the rest; `machine_identity_id` and `request_id` are outside the hash chain by design; SIEM forwarding is best effort (bounded queue, drops are counted in `keyorix_siem_forwards_total`, optional `audit.siem.spool_dir`); the session absolute lifetime ceiling is optional and off by default; the ENISA Single Reporting Platform registration is in progress; telemetry is stated as none, with a link to the egress inventory. Stale roadmap statements (OIDC service-account auth, the "Q3 2026" line, the purge roadmap, "lives in your PostgreSQL") and the BSI APP.bd.6 summary counts are corrected.

### Testing

- Documentation only; `go test ./internal/docsdrift/ ./internal/threatmodelcheck/ ./internal/auditverify/` and `scripts/changelog-assemble.sh --check` pass.
