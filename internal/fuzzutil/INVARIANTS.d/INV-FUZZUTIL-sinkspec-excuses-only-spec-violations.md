- **INV-FUZZUTIL-sinkspec-excuses-only-spec-violations** `internal/fuzzutil/sinkspec`
  classifies a sink call as an expected rejection only when the input violates the
  spec declared for that sink AND the sink rejected it. A rejected valid input and an
  ACCEPTED invalid input are findings, never excused. `Classify` takes the structured
  `Input` and a `rejected` bool only: no error value or message, so a spec cannot be
  declared from the product's own error text; a spec comes from constants or from the
  product validator via `Spec.Real`. Why: review of 2026-12-10 (cause H-GEN), records
  KFZ-2026-163/166/167/179/213: harness input that was invalid for the sink was
  reported as a product failure, and the older excuse (`isPGTextEncodingReject`,
  since removed, keyed on the PG message) could excuse a valid payload. The store
  harness (`pgDivergenceExcused`) additionally requires a structured `*pgconn.PgError`
  with SQLSTATE 22021, so an invalid payload with any other PG error stays a finding. Guard:
  `TestInvalidInputAcceptedIsStillAFinding`, `TestValidInputRejectedIsStillAFinding`,
  `TestExcuseDependsOnTheDeclaration`, `TestClassifyHasNoErrorTextParameter` in
  `internal/fuzzutil/sinkspec`; each direction watched red by mutating `Classify`.
  NOT covered: that `Classify` itself knows the reason the sink rejected (a caller that
  does not check the reason, as the store harness now does via SQLSTATE, excuses any
  rejection of an invalid input), and spec completeness (a
  missing rule makes an invalid input look valid, so its rejection stays a finding).
