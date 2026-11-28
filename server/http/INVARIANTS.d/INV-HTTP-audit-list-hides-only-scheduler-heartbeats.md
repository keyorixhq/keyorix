- **INV-HTTP-audit-list-hides-only-scheduler-heartbeats** `GET /api/v1/audit/logs` hides the
  scheduler's own `admin_job.*` heartbeat rows (kind `system`, `ExcludeSystemJobEvents`) from
  the list and its `total` by default, and lists them on `include_system_jobs=true` or when the
  caller asks for one exactly (an `admin_job.*` `action` or a `request_id`). It is a read-side
  filter only: `/audit/export`, `/audit/verify` and the chain head never set it and see every
  stored row. Why: #4807 (one heartbeat per scheduler tick buried the demo's audit list).
  Guard: `handlers` `TestAuditLogs_SystemJobHeartbeatsHiddenByDefault` (default, opt-in,
  exact action and request_id, unrelated action, CSV export). **Not covered**: gRPC
  `GetAuditLogs` and `/audit/search` do not apply the filter and still list heartbeats.
