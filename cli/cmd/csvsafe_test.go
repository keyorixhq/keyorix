package cmd

import (
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

// TestCSVSafe covers csvSafe, the formula-injection guard (CWE-1236) applied to
// server-supplied free text in the rbac-audit and machine-hygiene CSV exports.
func TestCSVSafe(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"empty is unchanged", "", ""},
		{"plain text", "alice", "alice"},
		{"equals", "=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"},
		{"plus", "+1+1", "'+1+1"},
		{"minus", "-2+3", "'-2+3"},
		{"at", "@SUM(A1)", "'@SUM(A1)"},
		{"tab", "\t=1", "'\t=1"},
		{"carriage return", "\r=1", "'\r=1"},
		{"trigger character not first is left alone", "a=1", "a=1"},
		{"already quoted is not quoted twice", "'=1", "'=1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := csvSafe(c.in)
			if got != c.want {
				t.Fatalf("csvSafe(%q) = %q, want %q", c.in, got, c.want)
			}
			if got != cliout.CSVSafe(c.in) {
				t.Fatalf("csvSafe(%q) = %q differs from cliout.CSVSafe = %q: the two copies must stay identical", c.in, got, cliout.CSVSafe(c.in))
			}
		})
	}
}
