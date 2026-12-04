- **INV-CORE-audit-description-no-external-error-text** An audit-event description written in
  `internal/core` never carries the text of an error or a recovered panic value that can originate
  outside core: storage and driver errors, panic values, errors from net/http, SMTP, DNS, cloud
  SDKs, rotation backends, TSA/RFC 3161 parsing, or anything wrapping them. Such text can quote
  row data or input, and an audit row is read by auditors, exported and forwarded to SIEMs. The
  description keeps fixed wording plus the ids and enums it already named; the detail goes to the
  operator log (`log.Printf`, `SECURITY:` where nearby code uses it). A description may contain
  the text of core's own errors whose message is a constant written in `internal/core` (with ids
  only), or the output of a classifier that maps an error to fixed text
  (`ClassifySecretReadDenial`, `mfaResetTargetRefusal`, `invitationAcceptAuditCause`). Why:
  KFZ-2026-206 (FuzzPanicDumpCanary, fuzz-corpus intake #257/#258) put a canary panic value into
  `auth.session_facts_unavailable`; an AST scan then found the same shape at 60+ other sites.
  Guard: `audit_description_error_echo_guard_test.go:TestAuditDescriptions_DoNotFormatErrorText`
  (type-checked scan of every non-test file: sinks are derived from writes to
  `AuditEvent.Description` back through parameters, locals, struct fields, return values and
  `strings.Builder` writes, so every `writeAuditEvent*` wrapper is covered without being named;
  allowed sites are listed in `auditEchoAllowed` with the sentinel and a per-key count),
  calibrated by `TestAuditDescriptions_DoNotFormatErrorText_Calibration` (red and green shapes);
  `session_facts_audit_no_echo_test.go` asserts the effect for one site. **Not covered**, as the
  guard's doc comment states: calls it cannot resolve in the package (interface methods,
  func-typed fields and parameters; func literals passed as arguments are listed and reviewed in
  `auditEchoUnbound`), error text hidden inside a value whose static type carries no text (a
  struct holding an error formatted with `%v`), the `Diff` column, and audit rows written outside
  `internal/core` (server/http, server/grpc, cli).
