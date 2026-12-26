package cliout

import (
	"strings"
	"testing"
	"unicode"
)

// FuzzSanitizeForTerminal is CLI-FUZZ target 1 (ADR-108): SanitizeForTerminal is the
// CLI's sole terminal-injection defense for attacker/server-controlled free text before
// it reaches the user's terminal. The invariant it must uphold for ANY input:
//
//  1. Never panics.
//  2. The output contains no rune for which unicode.IsControl is true -- this covers
//     every C0 control byte (including ESC 0x1B, the lead-in for every CSI/OSC escape
//     sequence) and every C1 control rune, not just a specific escape-sequence
//     blocklist. \t and \n are themselves control runes and are removed/mapped too
//     (the doc comment's "tabs become a single space" -- SanitizeForTerminal does not
//     preserve raw \n either, unlike the task's informal "except \n and \t" framing).
//  3. Idempotent: sanitizing already-sanitized output is a no-op.
func FuzzSanitizeForTerminal(f *testing.F) {
	nel := string(rune(0x85))   // C1 control: Next Line
	csiC1 := string(rune(0x9b)) // C1 control: single-byte CSI

	seeds := []string{
		"",
		"plain text",
		"tab\tseparated",
		"newline\nhere",
		"\x1b[31mred\x1b[0m",       // CSI color escape
		"\x1b]0;evil title\x07",    // OSC window-title injection
		"\x1bP+q evil\x1b\\",       // DCS
		"\x00\x01\x02\x03",         // C0 controls
		nel + csiC1,                // C1 controls
		"café",                     // non-control multibyte, must survive
		"a\x7fb\x80c\u009fd",       // DEL and the last C1 controls
		"emoji 🔐 and 日本語",          // wide runes survive
		"\xff\xfe not valid utf8",  // invalid UTF-8 bytes
		string([]byte{0x1b, 0x5b}), // truncated CSI lead-in
		"\u061c",                   // ALM: Cf, dropped as a bidi formatting rune
		"a\u202eb\u2066c\u200fd",   // RLO, LRI, RLM between ordinary text
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		var out string
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("SanitizeForTerminal panicked on %q: %v", s, r)
				}
			}()
			out = SanitizeForTerminal(s)
		}()

		for _, r := range out {
			if unicode.IsControl(r) {
				t.Fatalf("SanitizeForTerminal(%q) = %q still contains control rune %U", s, out, r)
			}
		}

		if strings.ContainsRune(out, 0x1b) {
			t.Fatalf("SanitizeForTerminal(%q) = %q still contains ESC", s, out)
		}

		// Independent reference: a tab becomes one space, every other control rune (Cc:
		// C0, DEL, C1) and every bidi formatting rune (Cf) is dropped, everything else survives byte-for-byte (an invalid
		// byte reads as U+FFFD, as the range loop and strings.Map both do).
		var want strings.Builder
		for _, r := range s {
			switch {
			case r == '\t':
				want.WriteRune(' ')
			case unicode.Is(unicode.Cc, r), isBidiFormatting(r):
			default:
				want.WriteRune(r)
			}
		}
		if out != want.String() {
			t.Fatalf("SanitizeForTerminal(%q) = %q, reference %q", s, out, want.String())
		}

		again := SanitizeForTerminal(out)
		if again != out {
			t.Fatalf("SanitizeForTerminal is not idempotent: SanitizeForTerminal(%q) = %q, but SanitizeForTerminal(that) = %q", s, out, again)
		}
	})
}

// isBidiFormatting is the reference's own list of the bidirectional formatting runes
// SanitizeForTerminal drops (category Cf, so unicode.IsControl and the Cc check miss
// them): LRE, RLE, PDF, LRO, RLO, LRI, RLI, FSI, PDI, LRM, RLM and ALM. Written as
// literals, not taken from pkg/textsafety, so the reference stays independent of the
// code it checks.
func isBidiFormatting(r rune) bool {
	switch r {
	case 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C:
		return true
	}
	return false
}
