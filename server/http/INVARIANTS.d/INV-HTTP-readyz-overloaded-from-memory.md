- **INV-HTTP-readyz-overloaded-from-memory** `GET /readyz` answers `503
  {"status":"not_ready","reason":"overloaded"}` only while the admission limiter's readiness
  (`internal/admission/readiness.go`) reports overloaded, read from memory on every request: it is
  never cached with the database check and never queries the database, and an unreachable database
  is reported first. With `server.admission.enabled: false` the limiter is nil and `/readyz` never
  reports overloaded. `/health` never reflects load. Why: ADR-142 section 8. Guard:
  `server/http/handlers/readiness_test.go:TestReadinessCheck_OverloadedReason`; the entry and exit
  rules: `internal/admission/readiness_test.go:TestReadiness_OverloadedNeedsSustainedRefusals`,
  `TestReadiness_ExitNeedsCalm`. **Not covered**: the gRPC health service does not report
  overload.
