package core

import "testing"

// TestNormalizeRecoveryCode_ASCIIOnly: #5650. Only ASCII letters are upper-cased, so
// U+017F (long s), U+0131 (dotless i) and the like never fold onto a stored code.
func TestNormalizeRecoveryCode_ASCIIOnly(t *testing.T) {
	cases := map[string]string{
		"abcde-fghjk":     "ABCDEFGHJK",
		"  ABCDE FGHJK\t": "ABCDEFGHJK",
		"ABCDEſFGHJ":      "ABCDEſFGHJ",
		"abcdıfghjk":      "ABCDıFGHJK",
		"KABCDEFGHJ":      "KABCDEFGHJ", // KELVIN SIGN stays itself
	}
	for in, want := range cases {
		if got := normalizeRecoveryCode(in); got != want {
			t.Errorf("normalizeRecoveryCode(%q) = %q, want %q", in, got, want)
		}
	}
}
