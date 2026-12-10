### Documentation
- **OpenAPI: `POST /api/v1/admin/jobs/purge-audit-logs` and three more routes are now in the spec.** The purge job (request `retention_days` >= 7, 200 `deleted_count`/`cutoff_time`, 400/401/403/500, system.write) is contract-tested against the handler; `GET /license/status`, `GET /compliance/snapshots` and `GET /admin/scheduler-metrics` are described too. The generated web types are refreshed. No handler, route or error text changed.

### Internal
- **Groups page truncation notice derives its row cap from one constant.** `GROUP_SHARED_SECRETS_CAP` replaces the hardcoded "10000"; `rbac.test.ts` fails if it drifts from the server's `maxUnboundedListRows`. The stale `GET /projects/{id}/members` note in `anyMappedResponsesDrift.test.ts` is removed.
