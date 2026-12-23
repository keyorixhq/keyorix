- **INV-LOG-text-record-encoded** In text mode (`Setup("text"|"", w)`) a record written
  through the standard logger is encoded by `NewTextWriter` before it reaches the sink:
  control runes and bidi formatting runes are dropped, invalid UTF-8 becomes U+FFFD
  (`pkg/textsafety`, the one shared definition of displayable text), and every line of a
  record after the first is indented, so text inside a record (a stored name, a wrapped
  error from a remote service) cannot start a line at column 0 and read as a second
  record. A record of printable ASCII passes through byte for byte. JSON mode is
  unchanged (it escapes). A batch of finished single-line records (the HTTP access log)
  is written through `LineWriter.WriteLines`, each line its own record. Why: before the
  encoder the `%v` of an error or a free-text field could carry CR/LF/ESC straight into
  the sink. Guard: `TestTextMode_LineBreakInFieldCannotStartARecord`,
  `TestTextWriter_NoHostileInputStartsARecordOrKeepsAControlRune` in `internal/logging`.
