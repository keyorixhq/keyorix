package roundtrip

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// intCodec is a correct codec: decimal text for an int.
func intCodec() Codec[int] {
	return Codec[int]{
		Name: "int",
		Parse: func(s string) (int, bool) {
			n, err := strconv.Atoi(s)
			return n, err == nil
		},
		Serialise: strconv.Itoa,
		Equal:     func(a, b int) bool { return a == b },
	}
}

func TestCodecCorrectPairPasses(t *testing.T) {
	c := intCodec()
	for _, n := range []int{0, -1, 1 << 53, -1 << 63} {
		if err := c.CheckValue(n); err != nil {
			t.Errorf("value %d: %v", n, err)
		}
	}
	// "+007" and "007" are accepted and canonicalise to "7"; "x" is rejected and skipped.
	for _, s := range []string{"+007", "007", "-0", "x", ""} {
		if err := c.CheckText(s); err != nil {
			t.Errorf("text %q: %v", s, err)
		}
	}
}

func TestCodecFlagsLossyValueLaw(t *testing.T) {
	c := intCodec()
	c.Serialise = func(x int) string { return strconv.Itoa(x & 0xffff) } // drops high bits
	if err := c.CheckValue(1 << 20); err == nil || !strings.Contains(err.Error(), "value law") {
		t.Fatalf("planted lossy serialiser not flagged: %v", err)
	}
}

func TestCodecFlagsRejectedOwnOutput(t *testing.T) {
	c := intCodec()
	c.Serialise = func(x int) string { return "0x" + strconv.FormatInt(int64(x), 16) } // Atoi rejects it
	if err := c.CheckValue(10); err == nil {
		t.Fatal("serialisation the parser rejects was not flagged")
	}
	if err := c.CheckText("10"); err == nil || !strings.Contains(err.Error(), "fixed point") {
		t.Fatalf("canonical form the parser rejects was not flagged: %v", err)
	}
}

func TestCodecFlagsUnstableCanonicalForm(t *testing.T) {
	// Parse keeps the value but serialise appends a marker each pass it is
	// handed a marker-free value, then drops it: spelling drifts on every pass.
	flip := false
	c := intCodec()
	c.Serialise = func(x int) string {
		flip = !flip
		if flip {
			return strconv.Itoa(x)
		}
		return strconv.Itoa(x) + " "
	}
	c.Parse = func(s string) (int, bool) {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		return n, err == nil
	}
	if err := c.CheckText("5"); err == nil || !strings.Contains(err.Error(), "unstable") {
		t.Fatalf("unstable canonical form not flagged: %v", err)
	}
}

func TestIdempotentFlagsPlantedNonIdempotent(t *testing.T) {
	stripOne := func(s string) string { return strings.TrimPrefix(s, "a") }
	if err := IdempotentString("stripOne", stripOne, "aab"); err == nil {
		t.Fatal("planted non-idempotent function not flagged")
	}
	if err := IdempotentString("stripOne", stripOne, "b"); err != nil {
		t.Fatalf("false positive on an input the function is stable for: %v", err)
	}
	if err := IdempotentString("lower", strings.ToLower, "ÄÖ Σ"); err != nil {
		t.Fatalf("false positive on an idempotent function: %v", err)
	}
}

func TestEquivalenceAgrees(t *testing.T) {
	full := KeyRelation("unicode-lower", strings.ToLower)
	same := KeyRelation("unicode-lower-again", func(s string) string {
		return strings.Map(unicode.ToLower, s)
	})
	asciiOnly := KeyRelation("ascii-lower", func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + 32
			}
			return r
		}, s)
	})
	if err := EquivalenceAgrees("ÄÖ", "äö", full, same); err != nil {
		t.Fatalf("agreeing relations flagged: %v", err)
	}
	if err := EquivalenceAgrees("AO", "ao", full, asciiOnly); err != nil {
		t.Fatalf("ASCII pair must agree: %v", err)
	}
	err := EquivalenceAgrees("ÄÖ", "äö", full, asciiOnly)
	if err == nil || !strings.Contains(err.Error(), "ascii-lower=false") {
		t.Fatalf("planted ASCII-only fold not flagged: %v", err)
	}
	if EquivalenceAgrees("a", "a", full) == nil {
		t.Fatal("a single relation must be refused as a misuse")
	}
}

func TestVariantsCoverTheClasses(t *testing.T) {
	has := func(base string, want string) bool { return slices.Contains(Variants(base), want) }
	cases := []struct{ name, base, want string }{
		{"NFD", "é", norm.NFD.String("é")},
		{"NFKC compat", "ﬁle", "file"},
		{"upper", "alice", "ALICE"},
		{"turkish dotless", "iI", "ıİ"},
		{"final sigma", "οδοσ", "οδος"},
		{"zero width prefix", "ab", "\u200bab"},
		{"bidi override suffix", "ab", "ab\u202e"},
		{"confusable, one letter", "apple", "\u0430pple"},
		{"confusable, all letters", "apple", "\u0430\u0440\u0440\u04cf\u0435"},
		{"trailing dot", "ab", "ab."},
		{"trailing space", "ab", "ab "},
		{"separator swap", "a.b", "a/b"},
	}
	for _, c := range cases {
		if !has(c.base, c.want) {
			t.Errorf("%s: Variants(%q) lacks %q", c.name, c.base, c.want)
		}
	}
	for _, s := range Seeds {
		v := Variants(s)
		if len(v) > 96 {
			t.Errorf("Variants(%q) returned %d entries, cap is 96", s, len(v))
		}
		if slices.Contains(v, s) {
			t.Errorf("Variants(%q) contains the seed itself", s)
		}
	}
}
