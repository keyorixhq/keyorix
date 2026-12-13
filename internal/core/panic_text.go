package core

import "github.com/keyorixhq/keyorix/internal/besteffort"

// panicText renders a recovered panic value as one quoted, escaped line. The value can carry
// text from outside the process (a driver or SMTP message, a request field a nil-map panic
// echoes), and a raw newline in it would let it forge a separate log line, including a fake
// "SECURITY:" one, or inject extra lines into an error text that is later logged.
// INV-CORE-recovered-value-one-line: every use of a recover() result as a log or error
// argument goes through here (guards.TestRecoveredValueIsRenderedOnOneLine). The stack from
// debug.Stack() is not passed through it: it stays on its own lines.
func panicText(r any) string { return besteffort.OneLine(r) }
