package cliout

import (
	"bytes"
	"strings"
	"testing"
)

// TestTableRow_EncodesEveryCell: a cell holding server text with an escape sequence,
// a line break or a bidi override is printed as plain text on its own row.
func TestTableRow_EncodesEveryCell(t *testing.T) {
	var buf bytes.Buffer
	tb := NewTable(&buf, "ID", "NAME")
	tb.Row(1, "db\x1b]0;title\x07\r\nForged\trow\u202e")
	if err := tb.Flush(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\r\a\u202e") || strings.Contains(out, "\nForged") {
		t.Fatalf("table printed raw server text: %q", out)
	}
	if !strings.Contains(out, "titleForged row") {
		t.Fatalf("printable text lost: %q", out)
	}
}
