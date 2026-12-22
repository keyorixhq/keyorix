package logging

import (
	"bytes"
	"io"
	"strings"

	"github.com/keyorixhq/keyorix/pkg/textsafety"
)

// continuationIndent starts every line of a record after its first, so a line that
// belongs to a record never begins at column 0, where the next record starts.
const continuationIndent = "    "

// NewTextWriter returns an io.Writer for the standard logger that encodes each record
// for a line-oriented text sink. One Write is one record (the standard logger writes
// exactly one per call). Inside a record:
//
//   - control runes (CR, ESC, NUL, DEL, C1) and bidirectional formatting runes are
//     dropped and invalid UTF-8 becomes U+FFFD (pkg/textsafety, the one shared
//     definition of displayable text);
//   - a line break is kept, but every line after the first is indented, so a value
//     that holds a line break cannot start something that reads as a new record.
//
// A record that is already printable single-line text is passed through unchanged.
// The writer returned also implements LineWriter.
func NewTextWriter(dst io.Writer) io.Writer { return &textWriter{dst: dst} }

// LineWriter is implemented by the text writer for callers that hand the standard
// logger's destination a batch of finished single-line records in one write (the HTTP
// access log). Each line of the batch is encoded as its own record, so none is
// indented as if it continued the one before.
type LineWriter interface {
	WriteLines(p []byte) (int, error)
}

type textWriter struct{ dst io.Writer }

func (w *textWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if n := len(p); p[n-1] == '\n' && plainLine(p[:n-1]) {
		return w.dst.Write(p)
	}
	rec := strings.TrimSuffix(string(p), "\n")
	return w.emit(appendRecord(make([]byte, 0, len(p)+16), rec), len(p))
}

func (w *textWriter) WriteLines(p []byte) (int, error) {
	if i := bytes.IndexByte(p, '\n'); i == len(p)-1 && plainLine(p[:i]) {
		return w.dst.Write(p) // a batch of one clean line
	}
	out := make([]byte, 0, len(p)+16)
	for s := string(p); len(s) > 0; {
		var line string
		line, s, _ = strings.Cut(s, "\n")
		out = appendRecord(out, line)
	}
	return w.emit(out, len(p))
}

// emit writes the encoded bytes in one call and reports the caller's length, so a
// shorter or longer encoding is not mistaken for a short write.
func (w *textWriter) emit(out []byte, n int) (int, error) {
	if _, err := w.dst.Write(out); err != nil {
		return 0, err
	}
	return n, nil
}

// appendRecord appends rec, encoded, and a terminating line break.
func appendRecord(out []byte, rec string) []byte {
	for i, line := range strings.Split(textsafety.Block(rec), "\n") {
		if i > 0 {
			out = append(out, '\n')
			out = append(out, continuationIndent...)
		}
		out = append(out, line...)
	}
	return append(out, '\n')
}

// plainLine reports whether s is printable ASCII (plus TAB) on one line: the common case,
// which needs no encoding and no allocation.
func plainLine(s []byte) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 && c != '\t') || c >= 0x7f {
			return false
		}
	}
	return true
}
