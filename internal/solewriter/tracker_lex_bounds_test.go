package solewriter

// MUTANT-FLOORS-DEC-1: the exact edges of the tracker's lexer helpers, which the
// statement-level tests reach only through whole statements.

import "testing"

func TestIdentCont_EveryByte(t *testing.T) {
	for c := range 256 {
		b := byte(c)
		want := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
			b == '_' || b == '$' || b >= 0x80
		// The reference spells the set out by listing it, not by repeating the ranges.
		listed := false
		for _, r := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$" {
			if byte(r) == b {
				listed = true
			}
		}
		if b >= 0x80 {
			listed = true
		}
		if want != listed {
			t.Fatalf("reference disagrees at %#x", b)
		}
		if got := identCont(b); got != listed {
			t.Errorf("identCont(%#x %q) = %v, want %v", b, b, got, listed)
		}
	}
}

func TestEPrefixed(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		i    int
		want bool
	}{
		{"'x'", 0, false},
		{"e'x'", 1, true},
		{"E'x'", 1, true},
		{"(e'x'", 2, true},
		{" E'x'", 2, true},
		{"ae'x'", 2, false},
		{"1e'x'", 2, false},
		{"_E'x'", 2, false},
		{"x'x'", 1, false},
		{"ee'x'", 2, false},
		{"select 'x'", 7, false},
	} {
		if got := ePrefixed(tc.sql, tc.i); got != tc.want {
			t.Errorf("ePrefixed(%q, %d) = %v, want %v", tc.sql, tc.i, got, tc.want)
		}
	}
}

func TestStringEnd(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		escapes bool
		end     int
		ok      bool
	}{
		{`'a'`, false, 3, true},
		{`'a''b'`, false, 6, true},   // a doubled quote stays inside
		{`'a''b' x`, false, 6, true}, //
		{`'a'x`, false, 3, true},     // a quote followed by another byte ends it
		{`'abc`, false, 0, false},    // unterminated
		{`'abc\`, false, 0, false},   // a backslash as the last byte
		{`'a\'b'`, false, 0, false},  // backslash before a quote: ambiguous, refused
		{`'a\nb'`, false, 6, true},   // a backslash before anything else is plain text
		{`'a\'b'`, true, 6, true},    // E-string: the backslash escapes the quote
		{`'a\\'`, true, 5, true},     // E-string: an escaped backslash
		{`'abc\`, true, 0, false},    // E-string cut after the backslash
		{`'a'''`, false, 5, true},    // doubled quote then the closing one
		{`'a''`, false, 0, false},    // doubled quote with no closing one
		{`'`, false, 0, false},
	} {
		end, ok := stringEnd(tc.sql, 0, tc.escapes)
		if end != tc.end || ok != tc.ok {
			t.Errorf("stringEnd(%q, escapes=%v) = (%d, %v), want (%d, %v)", tc.sql, tc.escapes, end, ok, tc.end, tc.ok)
		}
	}
}

func TestQuotedIdentEnd(t *testing.T) {
	for _, tc := range []struct {
		sql string
		end int
		ok  bool
	}{
		{`"a"`, 3, true},
		{`"a""b"`, 6, true},
		{`"a"x`, 3, true},
		{`"a`, 0, false},
		{`"a""`, 0, false},
		{`"`, 0, false},
		{`""""`, 4, true},
	} {
		end, ok := quotedIdentEnd(tc.sql, 0)
		if end != tc.end || ok != tc.ok {
			t.Errorf("quotedIdentEnd(%q) = (%d, %v), want (%d, %v)", tc.sql, end, ok, tc.end, tc.ok)
		}
	}
}

func TestLexStatement_Edges(t *testing.T) {
	for _, tc := range []struct {
		sql   string
		clean string
		ok    bool
	}{
		{`"a" b`, `"a" b`, true},               // a quoted identifier at offset 0
		{`select $$$$`, `select $$$$`, true},   // an empty dollar-quoted body
		{`select $$a$$`, `select $$a$$`, true}, //
		{`select 1 -- c`, `select 1  `, true},  // a comment that runs to the end
		{`select 1 --`, `select 1  `, true},    //
		{"select 1 -- c\nfrom t", "select 1  \nfrom t", true},
	} {
		clean, ok := lexStatement(tc.sql)
		if clean != tc.clean || ok != tc.ok {
			t.Errorf("lexStatement(%q) = (%q, %v), want (%q, %v)", tc.sql, clean, ok, tc.clean, tc.ok)
		}
	}
	if _, ok := lexStatement(`U&"a"`); ok {
		t.Error(`U&"a" must be refused`)
	}
	if _, ok := lexStatement(`select $$a`); ok {
		t.Error("an unterminated dollar quote must be refused")
	}
}
