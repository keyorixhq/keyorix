package cmd

import "testing"

// TestSanitizeDigestBody covers sanitizeDigestBody, which strips control characters from the
// server-supplied compliance digest before `keyorix compliance digest` prints it, so a
// crafted digest cannot inject terminal escape sequences. Line structure must survive.
func TestSanitizeDigestBody(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"plain multi-line body keeps its newlines", "line1\nline2\n", "line1\nline2\n"},
		{"ANSI colour escape loses its ESC byte", "ok \x1b[31mred\x1b[0m", "ok [31mred[0m"},
		{"OSC title-set loses ESC and BEL", "a\x1b]0;pwned\x07b", "a]0;pwnedb"},
		{"cursor-up rewrite attempt on a later line", "ok\n\x1b[1A\x1b[2Kforged", "ok\n[1A[2Kforged"},
		{"carriage return is dropped", "good\rforged", "goodforged"},
		{"tab becomes one space", "a\tb", "a b"},
		{"C1 control (CSI 0x9b) is dropped", "x\u009b31my", "x31my"},
		{"non-ASCII text is kept", "Привет, 世界", "Привет, 世界"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sanitizeDigestBody(c.in); got != c.want {
				t.Fatalf("sanitizeDigestBody(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}
