- **INV-ADMISSION-one-counter-per-refusal** Every refusal increments exactly one
  `keyorix_admission_refused_total{transport,class,reason}` series, labelled with the
  request's class (an export refused at the normal-slot stage is still `export`, an unknown
  class is `normal`), and one `wait_seconds{outcome="refused"}` sample; every exempt
  admission increments exactly one `exempt_total` series and no refusal series. Why: ADR-142
  section 6: the alerts and the capacity dashboards read these series. Guard:
  `internal/admission/limiter_metrics_adversarial_test.go`
  (`TestLimiter_EveryRefusalCountsOnceWithItsClass`,
  `TestLimiter_ExemptCountsInFlightAndReturnsToZero`),
  `server/http/admission_adversarial_test.go` (`TestAdmission_EveryRouteFollowsItsTableClass`).
