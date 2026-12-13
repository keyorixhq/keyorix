- **INV-CORE-recovered-value-one-line** A value returned by `recover()` is never formatted
  into a log line or an error text as it is: it goes through `panicText` (`besteffort.OneLine`,
  `strconv.Quote` of the printed value), so the whole value is one quoted, escaped line. A
  panic value can carry text from outside the process (an error built from a request field, a
  driver message, a map key); a bare `%v`/`%s`/`%+v` let a newline in it start a log line of
  its own, including a forged `SECURITY:` line an operator or a log-based alert would act on.
  The stack stays on its own lines (`debug.Stack()` is ours, not attacker text). The allowed
  uses of the recovered variable are a nil test, a re-panic (`panic(r)`), and `panicText(r)`;
  `logAuditEmitPanic` takes the already rendered string, so passing it the raw value is
  flagged too. Why: ~60 sites in the core family logged the raw value (#5324).
  Guard: `internal/core/guards/recovered_value_one_line_guard_test.go`
  `TestRecoveredValueIsRenderedOnOneLine` (an AST scan of every core family file: any use of a
  `recover()` result other than the three above fails), proven red by
  `TestRecoveredValueGuard_FlagsRawUses` (inline bad fixture: six raw uses, six findings; its
  good twin is clean), and `internal/core/panic_log_forgery_test.go` `TestRecoveredValue_*`
  (a best-effort log, a wrapped error and a fail-closed path fed a value containing
  `"\nSECURITY: forged"`: no output line starts with it).
  **Not covered**: code outside the core family (fixed by hand in the same change; not
  scanned), a recovered value stored in a struct field or returned (reported, not followed),
  and error text from a driver or a library that is logged raw but was never a recovered value.
