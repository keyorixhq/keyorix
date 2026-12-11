### Fixed

- A secret value read refused because its audit row could not be written now answers like
  every other audit-log outage: REST `503` with `Retry-After` and code `audit_unavailable`
  (`GET /api/v1/secrets/{id}?include_value=true`, `GET /api/v1/secrets/value`, template
  render), gRPC `Unavailable` with reason `audit_unavailable` (`GetSecretValue`), message
  "could not record the read in the audit log; the value was not returned, retry". It was
  `500 InternalError` / `Internal`. The value was withheld before and still is.

### Testing

- `internal/core` `TestLogSecretReadWithProject_RefusedRow*` (SQLite and Postgres): the
  refused row returns the audit-unavailable error, leaves no audit or access-log row, and
  does not expose the storage cause in its chain.
- `server/http/handlers` `TestSecretValueRead_AuditRowRefused_Is503AuditUnavailable`: all
  three REST routes answer 503 `audit_unavailable` with no value, and 200 with the value
  once the audit log is back. `server/grpc/services`
  `TestSecretService_GetSecretValue_AuditRowRefusedIsUnavailable`: the same over gRPC.
- Red/green with `redproof.sh` against `origin/main` for all three.
