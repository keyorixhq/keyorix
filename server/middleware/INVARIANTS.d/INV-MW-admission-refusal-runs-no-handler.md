- **INV-MW-admission-refusal-runs-no-handler** A request the admission limit
  refuses (REST 503 `Overloaded` with `Retry-After` and a fixed body; gRPC
  `Unavailable` with a `retry-after` trailer) runs no handler and writes no row and
  no audit row, so a client may always retry it. An admitted request is never
  cancelled by the limit (no deadline or cancellation is added to its context), and
  its slot is given back when it returns, panics or runs out its request deadline;
  a stream gives its slot back at its first message, its end, or 2 s after open.
  Why: ADR-142 sections 5 and 6: shedding must be safe to retry and must never turn
  admitted work into a partial write. Guard: `server/http/admission_router_test.go`
  (`TestAdmission_RefusedRequestRunsNoHandlerWritesNothing`, SQLite and PostgreSQL
  via `fuzzworld.Worlds`; `TestAdmission_RefusesOverLimitWith503RetryAfterAndFixedBody`),
  `server/middleware/admission_test.go` (`TestAdmission_AdmittedRequestIsNeverCancelled`,
  `TestAdmission_SlotReleasedOnPanicAndAfterDeadline`),
  `server/grpc/interceptors/admission_test.go`
  (`TestGRPCAdmission_UnavailableWithRetryAfter`, `TestGRPCAdmission_StreamDoesNotHoldASlot`).
