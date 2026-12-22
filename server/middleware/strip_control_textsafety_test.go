package middleware

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// previousStripControl is stripControl as it was before it delegated to pkg/textsafety.
func previousStripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// The bidirectional formatting runes, listed here independently of pkg/textsafety.
var bidiRunes = []rune{0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C}

// Behaviour is preserved for every rune except the bidi formatting runes, which are now
// removed too.
func TestStripControl_SameAsBeforeForEveryRuneExceptBidi(t *testing.T) {
	bidi := map[rune]bool{}
	for _, r := range bidiRunes {
		bidi[r] = true
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		in := "a" + string(r) + "b"
		want := previousStripControl(in)
		if bidi[r] {
			want = "ab"
		}
		if got := stripControl(in); got != want {
			t.Fatalf("stripControl(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripControl_RemovesBidiFormattingRunes(t *testing.T) {
	in := "admin"
	for _, r := range bidiRunes {
		in += string(r)
	}
	if got := stripControl(in + "x"); got != "adminx" {
		t.Errorf("stripControl left a bidi formatting rune: %q", got)
	}
	if got := stripControl("user\u202egpj.exe"); got != "usergpj.exe" {
		t.Errorf("right-to-left override survived: %q", got)
	}
}

func TestStripControl_InvalidUTF8BecomesReplacementRune(t *testing.T) {
	for in, want := range map[string]string{
		"a\xffb":         "a\uFFFDb",
		"\xc3(":          "\uFFFD(",
		"\xed\xa0\x80z":  "\uFFFD\uFFFD\uFFFDz", // an encoded surrogate: three invalid bytes
		"ok\xe2\x82":     "ok\uFFFD\uFFFD",      // a truncated sequence
		"a\xff\nb\x1b[2": "a\uFFFDb[2",
	} {
		got := stripControl(in)
		if got != want || !utf8.ValidString(got) {
			t.Errorf("stripControl(%q) = %q, want %q", in, got, want)
		}
	}
}

// TAB was dropped, not turned into a space, before; it still is.
func TestStripControl_TabIsStillDropped(t *testing.T) {
	if got := stripControl("a\tb\t"); got != "ab" {
		t.Errorf("stripControl(tab) = %q, want %q", got, "ab")
	}
}
