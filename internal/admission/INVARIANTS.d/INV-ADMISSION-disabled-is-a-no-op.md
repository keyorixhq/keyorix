- **INV-ADMISSION-disabled-is-a-no-op** With `server.admission.enabled` false (however the
  rest of the block is filled in) `For` returns nil and stores nothing, the REST middleware
  returns the next handler itself, neither transport allocates or starts a goroutine per
  request, and no admission series moves. A zero or negative max_in_flight builds no limiter.
  Why: ADR-142: the limit is off by default and must cost nothing when off. Guard:
  `internal/admission/limiter_config_adversarial_test.go` (`TestLimiter_DisabledIsATrueNoOp`,
  `TestLimiter_ConfigEdges`), `server/middleware/admission_disabled_adversarial_test.go`
  (`TestAdmission_DisabledIsTheNextHandlerItself`),
  `server/grpc/interceptors/admission_disabled_adversarial_test.go`
  (`TestGRPCAdmission_DisabledIsANoOp`).
