- **INV-CORE-audit-description-no-external-error-text** An audit-event description written in
  `internal/core` never carries the text of an error or a recovered panic value that can originate
  outside core: storage and driver errors, panic values, errors from net/http, SMTP, DNS, cloud
  SDKs, rotation backends, TSA/RFC 3161 parsing, or anything wrapping them. Such text can quote
  row data or input, and an audit row is read by auditors, exported and forwarded to SIEMs. The
  description keeps fixed wording plus the ids and enums it already named; the detail goes to the
  operator log (`log.Printf`, `SECURITY:` where nearby code uses it). The same holds for the
  error columns an admin reads in the UI and API (`DynamicSecretLease.RevokeError`,
  `RotationPolicy.LastRotationError`) and for the audit rows the host-side `server/admin`
  commands write (the cause goes to the operator's console). A description may contain
  the text of core's own errors whose message is a constant written in `internal/core` (with ids
  only), the output of a classifier that maps an error to fixed text
  (`ClassifySecretReadDenial`, `mfaResetTargetRefusal`, `invitationAcceptAuditCause`), or fixed
  wording chosen by `errors.Is` over core sentinels (`LogSetupConsumeFailure` over the
  `setupRefusal` reasons, `ApproveRiskException` over the SoD-reference refusals). A stored row
  value of the record being refused (a checkpoint's or high-water mark's `key_version`) is not
  quoted either: asserted by `TestAuditCheckpoint_NoRebaselineOverCorruptedSignature` and
  `TestAuditCheckpoint_ForgedKeyVersionHighWaterDetected`; the same holds for the key version of
  a stored seal, key-transition record, checkpoint row or verification-state row in the verifier's
  reason text (`TestAuditStoredKID_*`; the CURRENT key version, from the operator's key files, is
  quoted with `%q`); not scanned for. Why: KFZ-2026-206
  (FuzzPanicDumpCanary, fuzz-corpus intake #257/#258) put a canary panic value into
  `auth.session_facts_unavailable`; an AST scan then found the same shape at 60+ other sites.
  Guard: `audit_description_error_echo_guard_test.go:TestAuditDescriptions_DoNotFormatErrorText`
  (type-checked scan of every non-test file: sinks are derived from writes to
  `AuditEvent.Description` back through parameters, locals, struct fields, return values (for a
  multi-value call, the one result the sink holds) and `strings.Builder` writes, so every
  `writeAuditEvent*` wrapper is covered without being named; it reports an error value, a
  `[]error`/`map[K]error`/array/pointer of errors, a recovered panic value, and a text field of
  an error value that no code in core assigns, such as `pgErr.Detail` or `urlErr.URL`; allowed
  sites, among them the reviewed uses `fe.Option` x2 and `partial.Leftover` x2, are listed in
  `auditEchoAllowed` with the reason and a per-key count; the base sinks also include the persisted
  error columns `RevokeError` and `LastRotationError` (struct-field writes, and the message
  arguments of `UpdateRotationState` and `RecordDynamicSecretLeaseRevocation`: a new error column
  is added to `auditEchoPersistedFields` / `auditEchoPersistedCalls` in the PR that adds it), and
  the same scan runs over `server/admin` as subtests, with `auditEchoOtherAllowed` and
  `auditEchoOtherUnbound`), calibrated by
  `TestAuditDescriptions_DoNotFormatErrorText_Calibration` (red and green shapes);
  `session_facts_audit_no_echo_test.go` asserts the effect for one site. **Not covered**, as the
  guard's doc comment states: calls it cannot resolve in the package (interface methods,
  func-typed fields and parameters; func literals passed as arguments are listed and reviewed in
  `auditEchoUnbound`), text that passes through a `[]byte` or `[]rune`
  (`string([]byte(err.Error()))`), the results of a multi-value call passed straight as another
  call's arguments (`f(g())`), a field core assigns that also gets values outside core, a model
  column holding error text that `auditEchoPersistedFields` does not name,
  error text hidden inside a value whose static type carries no text (a struct holding an error
  formatted with `%v`), a second description path to an allowlisted source (the allowlist is
  keyed on the source), the `Diff` column, and audit rows written outside `internal/core`
  (server/http, server/grpc and cli; server/admin is scanned).
