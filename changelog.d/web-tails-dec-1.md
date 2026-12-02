### Added
- **Audit page: "Show system job events" toggle.** The server hides the scheduler's `admin_job.*` heartbeat rows from the audit list by default (#4807); the new checkbox on the Audit Log tab lists them again by sending `include_system_jobs=true`. It is off by default and kept in the URL (`?system_jobs=1`), so a reload or a shared link keeps the view.

### Fixed
- **Generated web API types.** `web/src/types/api-generated.ts` was stale against `openapi.yaml` (secret retention override, audit-unavailable 503 responses); it is regenerated, and a vitest drift guard now fails `pnpm test` when it falls behind again.
