- **INV-MW-admission-after-auth-and-budget** The ADR-142 admission limit
  (`Admission`, `server.admission`) runs after Authentication and after the
  per-principal budget (`PrincipalRateLimit`), on REST and on gRPC
  (`AdmissionInterceptor` / `StreamAdmissionInterceptor` after the auth and
  rate-limit interceptors). A request with no principal never asks the limiter and
  takes no slot, so an unauthenticated flood cannot fill it; a caller over its own
  budget gets 429 before it reaches the limit, so a noisy principal is held back by
  its budget, not by the slots everyone shares. Why: ADR-142 section 3: the limit
  is shared, so what reaches it must already be identified and within its own
  budget. Guard: `server/http/admission_router_test.go`
  (`TestAdmission_UnauthenticatedFloodTakesNoSlot`,
  `TestAdmission_OverBudgetCallerGets429WithoutASlot`),
  `server/middleware/admission_test.go` (`TestAdmission_NoPrincipalTakesNoSlot`),
  `server/grpc/interceptors/admission_test.go`
  (`TestGRPCAdmission_NarrowingEmergencyAndUnauthenticatedNotRefused`). Not
  covered: the order is pinned by behaviour on the real router, not by parsing
  router.go; a reorder that keeps the behaviour passes.
