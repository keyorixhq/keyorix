package cmd

import (
	"bytes"
	"strings"
	"testing"
)

// The integrity notice is server-supplied text printed to the operator's terminal: control
// bytes in it must never reach the screen.
func TestPrintIntegrityNotice_StripsTerminalControls(t *testing.T) {
	var buf bytes.Buffer
	printIntegrityNotice(&buf, &auditIntegrityNotice{Message: "chain restarted \x1b[31mRED\x1b[0m\a\r forged line"})

	out := buf.String()
	for _, r := range strings.TrimSuffix(out, "\n") {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("control character %U in printed notice %q", r, out)
		}
	}
	if !strings.HasPrefix(out, "audit integrity notice: ") || !strings.HasSuffix(out, "\n") {
		t.Fatalf("notice is not one prefixed line: %q", out)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("notice must be exactly one line: %q", out)
	}
}

func TestPrintIntegrityNotice_NothingToPrint(t *testing.T) {
	var buf bytes.Buffer
	printIntegrityNotice(&buf, nil)
	printIntegrityNotice(&buf, &auditIntegrityNotice{})
	if buf.Len() != 0 {
		t.Fatalf("expected no output, got %q", buf.String())
	}
}
