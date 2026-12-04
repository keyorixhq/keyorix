- **INV-CORE-session-facts-audit-row-no-error-echo** The `EventSessionFactsUnavailable` audit row written by
  `ResolveSessionAuthFacts` names the refused request and user but never repeats the text of the failed session
  re-read (a recovered panic value or a storage error can quote row data; an audit row is read by auditors and
  exported). The operator log keeps the detail. Why: KFZ-2026-206 (FuzzPanicDumpCanary, fuzz-corpus intake
  #257/#258): the canary injected as the panic value of `GetSession#2` reached the audit row. Guard:
  `session_facts_audit_no_echo_test.go:TestResolveSessionAuthFacts_AuditRowDoesNotEchoTheFailure` (red without
  the fix: both the panic and the returned-error case echo the canary). **Not covered**: 31 to 33 other
  `writeAuditEvent*` calls in `internal/core` that format an error into the description (found with an AST
  scan 2026-12-04, e.g. `account.go:373`, `account.go:383`, `catalog.go:507`, `catalog.go:514`); whether each can carry
  secret-bearing text is not decided, and no guard enumerates them yet.
