- **INV-CORE-refused-value-read-row-is-audit-unavailable** A secret value read whose
  `secret.read` row (with its access-log `read` row) cannot be written withholds the value
  and is an audit outage, not an internal error: `LogSecretReadWithProject` returns an error
  wrapping `ErrValueReadUnrecorded` and `ErrMutationAuditUnavailable`, with the storage cause
  as text only, and leaves neither row behind. Every transport answers it like every other
  audit refusal (REST `503 audit_unavailable` + `Retry-After`, gRPC `Unavailable` with reason
  `audit_unavailable`) with `ValueReadUnrecordedMessage`. Why: G10 of the ADR-112 audit
  sweep (FIX-AUDIT-OUTAGE-CONNECT-READ-1): the value reads answered 500 / `Internal`, which
  clients and alerting treat as a server bug, not a retryable outage. Guard:
  `internal/core` `TestLogSecretReadWithProject_RefusedRowIsAuditUnavailable` (SQLite and
  pg-gated), `server/http/handlers` `TestSecretValueRead_AuditRowRefused_Is503AuditUnavailable`,
  `server/grpc/services` `TestSecretService_GetSecretValue_AuditRowRefusedIsUnavailable`; the
  derived reach file plus `TestEveryAuditUnavailableReachingHandlerMapsTheOutage` and
  `TestEveryAuditUnavailableReachingRPCMapsTheOutage` make every caller map it.
