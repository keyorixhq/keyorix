- **INV-ADMISSION-unclassified-is-normal** Only the narrowing and emergency classes are
  exempt. A REST route or gRPC method with no table row, an unknown or empty class, and a
  case or trailing-slash variant of an exempt gRPC method all take the Normal class and are
  refused under saturation; no route is silently exempt, and every exempt table row is a
  route the real router registers. Why: ADR-142 section 2: the exempt list is closed so an
  overload cannot be routed around by a new or misspelt endpoint. Guard:
  `server/http/admission_adversarial_test.go` (`TestAdmission_EveryRouteFollowsItsTableClass`),
  `server/grpc/interceptors/admission_classes_adversarial_test.go`
  (`TestGRPCAdmission_EveryTableRowGetsItsClass`),
  `internal/admission/limiter_metrics_adversarial_test.go`
  (`TestLimiter_EveryRefusalCountsOnceWithItsClass`).
