- **INV-HTTP-admission-narrowing-emergency-never-refused** Every `/api/v1` route and
  gRPC method that is a DELETE, or whose path or name contains revoke, suspend,
  lock, remove, end-impersonation or break-glass, has a row in the explicit
  admission class table (`internal/admission/classes.go`): narrowing, emergency,
  export, or normal with a written reason. Narrowing and emergency requests are
  never refused by the admission limit and take no slot, however full it is, so an
  operator can always revoke access or use break-glass on an overloaded server.
  Narrowing operations also have their own per-principal rate-limit bucket, so a
  principal's own reads cannot spend the budget a revocation needs. Why: ADR-142
  section 2: shedding load must never stop the operations that end an incident.
  Guard: `server/http/admission_class_guard_test.go`
  (`TestAdmissionClass_EveryCandidateRouteClassified` walks the real router and the
  registered gRPC services; report-only until promoted, see
  `docs/guard-rollout.d/`), `server/http/admission_router_test.go`
  (`TestAdmission_NarrowingAndEmergencyRoutesNeverRefused`),
  `server/http/principal_rate_limit_narrowing_test.go`
  (`TestPrincipalRateLimit_NarrowingNotBlockedByOwnReads`),
  `server/grpc/interceptors/rate_limit_narrowing_test.go`. Not covered: a route
  whose class depends on its body (`TransitionMachineIdentity`) is not classified,
  and a narrowing route named without any of the listed words is found only by review.
