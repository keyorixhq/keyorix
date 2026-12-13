package cliout

import "testing"

// TestCSVSafe_Triggers: one case per formula trigger (CWE-1236). The check is on the
// first rune, so the multi-byte full-width forms must be caught as well as the ASCII ones.
func TestCSVSafe_Triggers(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"empty is unchanged", "", ""},
		{"plain text", "alice", "alice"},
		{"equals", "=1+1", "'=1+1"},
		{"plus", "+1+1", "'+1+1"},
		{"minus", "-1+1", "'-1+1"},
		{"at", "@SUM(A1)", "'@SUM(A1)"},
		{"tab", "\t=1", "'\t=1"},
		{"carriage return", "\r=1", "'\r=1"},
		{"line feed", "\n=1", "'\n=1"},
		{"full-width equals U+FF1D", "＝1+1", "'＝1+1"},
		{"full-width plus U+FF0B", "＋1+1", "'＋1+1"},
		{"full-width minus U+FF0D", "－1+1", "'－1+1"},
		{"full-width at U+FF20", "＠SUM(A1)", "'＠SUM(A1)"},
		{"trigger not first is left alone", "a=1", "a=1"},
		{"trigger not first (full-width) is left alone", "a＝1", "a＝1"},
		{"already quoted is not quoted twice", "'=1", "'=1"},
		{"other non-ASCII start is left alone", "é=1", "é=1"},
		{"invalid UTF-8 start is left alone", "\xff=1", "\xff=1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CSVSafe(c.in); got != c.want {
				t.Fatalf("CSVSafe(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}
