package textsafety

import (
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// hostile is hand-built text covering each unsafe class: C0 controls including the ESC
// lead-ins of CSI/OSC/DCS sequences, CR and LF, DEL, C1 (single-rune CSI and NEL), every
// bidi formatting rune, and an invalid UTF-8 byte.
var hostile = map[string]string{
	"csi":         "a\x1b[2Jb",
	"osc-title":   "a\x1b]0;title\x07b",
	"osc52":       "a\x1b]52;c;Zm9v\x07b",
	"dcs":         "a\x1bP+q\x1b\\b",
	"cr-lf":       "a\r\nforged line",
	"nul":         "a\x00b",
	"del":         "a\x7fb",
	"c1-csi":      "a\u009b2Jb",
	"c1-nel":      "a\u0085b",
	"rlo":         "a\u202eb",
	"lri-pdi":     "a\u2066b\u2069",
	"lrm-rlm-alm": "a\u200e\u200f\u061cb",
	"invalid":     "a\xffb",
	"truncated":   "a\xe2\x80",
}

func assertNoUnsafe(t *testing.T, name, got string, allowLF, allowTab bool) {
	t.Helper()
	if !utf8.ValidString(got) {
		t.Errorf("%s: result is not valid UTF-8: %q", name, got)
	}
	for _, r := range got {
		if (r == '\n' && allowLF) || (r == '\t' && allowTab) {
			continue
		}
		if unicode.IsControl(r) || IsBidiFormatting(r) {
			t.Errorf("%s: result keeps unsafe rune %U: %q", name, r, got)
		}
	}
}

func TestLine_RemovesEveryUnsafeClass(t *testing.T) {
	for name, in := range hostile {
		got := Line(in)
		assertNoUnsafe(t, name, got, false, false)
		if !strings.HasPrefix(got, "a") {
			t.Errorf("%s: printable text lost: %q", name, got)
		}
	}
}

func TestBlock_KeepsLineBreaksAndTabsOnly(t *testing.T) {
	for name, in := range hostile {
		assertNoUnsafe(t, name, Block(in), true, true)
	}
	if got := Block("one\n\ttwo\r\n"); got != "one\n\ttwo\n" {
		t.Errorf("Block = %q, want LF and TAB kept, CR dropped", got)
	}
}

func TestLine_TabBecomesSpaceAndSafeTextIsUnchanged(t *testing.T) {
	if got := Line("a\tb"); got != "a b" {
		t.Errorf("Line(tab) = %q", got)
	}
	for _, s := range []string{"", "plain", "café 日本語 🔐", "\ufffd literal replacement char", "arabic ابت", "hebrew אבג"} {
		if got := Line(s); got != s {
			t.Errorf("Line(%q) = %q, want unchanged", s, got)
		}
		if got := Block(s); got != s {
			t.Errorf("Block(%q) = %q, want unchanged", s, got)
		}
	}
}

func TestLine_InvalidUTF8BecomesReplacementChar(t *testing.T) {
	if got := Line("a\xffb"); got != "a\ufffdb" {
		t.Errorf("Line = %q, want a U+FFFD b", got)
	}
}

func TestLineAndBlock_Idempotent(t *testing.T) {
	for name, in := range hostile {
		if once := Line(in); Line(once) != once {
			t.Errorf("%s: Line not idempotent: %q -> %q", name, once, Line(once))
		}
		if once := Block(in); Block(once) != once {
			t.Errorf("%s: Block not idempotent: %q -> %q", name, once, Block(once))
		}
	}
}

func TestCheckName(t *testing.T) {
	for name, in := range hostile {
		if err := CheckName(in); !errors.Is(err, ErrUnsafeName) {
			t.Errorf("%s: CheckName(%q) = %v, want ErrUnsafeName", name, in, err)
		}
	}
	for _, in := range []string{"x\ty", "x\ny"} {
		if err := CheckName(in); !errors.Is(err, ErrUnsafeName) {
			t.Errorf("CheckName(%q) = %v, want ErrUnsafeName", in, err)
		}
	}
	for _, ok := range []string{"db-password", "app/prod/DB_URL", "café", "名前", "with space", "a.b@c:d"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("CheckName(%q) = %v, want nil", ok, err)
		}
	}
}

func FuzzLine(f *testing.F) {
	for _, s := range hostile {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, b := Line(s), Block(s)
		assertNoUnsafe(t, "Line", l, false, false)
		assertNoUnsafe(t, "Block", b, true, true)
		if Line(l) != l || Block(b) != b {
			t.Fatalf("not idempotent for %q", s)
		}
		if (CheckName(s) == nil) != (Line(s) == s && !strings.ContainsAny(s, "\t")) {
			t.Fatalf("CheckName and Line disagree on %q", s)
		}
	})
}
