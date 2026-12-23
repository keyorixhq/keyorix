// Package identcanon is the identifier-canonicalisation oracle (KCANON-1): a
// deterministic generator of spelling variants of a name, and a pure decision
// function over what an API did with a name and one of its variants.
//
// Two names that normalise equal must get the same uniqueness treatment, the
// same lookup result and the same authorisation decision. The package holds no
// knowledge of any one API; an Adapter binds it to one identifier kind.
//
// Test support only: imported from _test.go files and fuzz targets.
package identcanon

import (
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Variant is one equivalence-suspect spelling of a base name.
type Variant struct {
	Class string // short class label, stable across runs
	Value string
}

var (
	zeroWidth = []rune{0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
	bidi      = []rune{0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
	spaces    = []string{" ", "\t", "\n", "\r", " ", "　", " "}
	controls  = []rune{0x00, 0x01, 0x07, 0x08, 0x1b, 0x1f, 0x7f}
)

// Variants returns the equivalence-suspect variants of base. maxLen is the
// kind's length limit in bytes (0 = no limit known: the long classes are
// skipped). Variants equal to base are dropped; the order is stable.
func Variants(base string, maxLen int) []Variant {
	var out []Variant
	add := func(class, v string) {
		if v != base {
			out = append(out, Variant{class, v})
		}
	}
	// Case.
	add("case-upper", strings.ToUpper(base))
	add("case-lower", strings.ToLower(base))
	add("case-title", strings.ToUpper(base[:min(1, len(base))])+strings.ToLower(base[min(1, len(base)):]))
	add("case-swap", swapCase(base))
	add("case-sharp-s", strings.ReplaceAll(base, "ss", "ß"))
	add("case-kelvin", strings.ReplaceAll(strings.ReplaceAll(base, "k", "K"), "K", "K"))
	add("case-dotless-i", strings.ReplaceAll(strings.ReplaceAll(base, "i", "ı"), "I", "İ"))
	// Unicode forms.
	add("nfc", norm.NFC.String(base))
	add("nfd", norm.NFD.String(base))
	add("nfkc", norm.NFKC.String(base))
	add("nfkd", norm.NFKD.String(base))
	add("fullwidth", fullwidth(base))
	add("combining-acute", base+"́")
	add("precomposed-e-acute", strings.Replace(base, "e", "é", 1))
	add("decomposed-e-acute", strings.Replace(base, "e", "é", 1))
	add("ligature-fi", strings.Replace(base, "fi", "ﬁ", 1))
	// Paths and separators.
	add("trailing-slash", base+"/")
	add("double-trailing-slash", base+"//")
	add("leading-slash", "/"+base)
	add("double-slash-inner", strings.ReplaceAll(base, "/", "//"))
	add("dot-prefix", "./"+base)
	add("dot-inner", "x/./"+base)
	add("dotdot", "x/../"+base)
	add("dot-suffix", base+"/.")
	add("dotdot-suffix", base+"/x/..")
	add("backslash", strings.ReplaceAll(base, "/", `\`))
	add("dot-trailing", base+".")
	// Percent encoding.
	add("pct-all", pctAll(base, false))
	add("pct-first", pctFirst(base))
	add("pct-double", pctAll(base, true))
	add("pct-path-escape", url.PathEscape(base)+"%2F")
	add("pct-slash", strings.ReplaceAll(base, "/", "%2F"))
	add("pct-lower-hex", strings.ToLower(pctAll(base, false)))
	// Invisible and directional characters, at start, middle and end.
	for _, r := range zeroWidth {
		addAround(add, fmt.Sprintf("zw-%04X", r), base, string(r))
	}
	for _, r := range bidi {
		addAround(add, fmt.Sprintf("bidi-%04X", r), base, string(r))
	}
	// Whitespace.
	for i, s := range spaces {
		add(fmt.Sprintf("ws-lead-%d", i), s+base)
		add(fmt.Sprintf("ws-trail-%d", i), base+s)
		add(fmt.Sprintf("ws-both-%d", i), s+base+s)
	}
	add("ws-double-inner", strings.Replace(base, string(base[len(base)/2]), "  ", 1))
	// ASCII control characters (no look-alikes).
	for _, r := range controls {
		addAround(add, fmt.Sprintf("ctl-%02X", r), base, string(r))
	}
	// Length limit.
	if maxLen > 0 {
		add("len-at-limit", padTo(base, maxLen))
		add("len-over-limit", padTo(base, maxLen+1))
		add("len-prefix-trunc", padTo(base, maxLen)[:maxLen-1])
	}
	return out
}

func addAround(add func(class, v string), class, base, ins string) {
	add(class+"-start", ins+base)
	add(class+"-mid", base[:len(base)/2]+ins+base[len(base)/2:])
	add(class+"-end", base+ins)
}

func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 32
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return r
	}, s)
}

// fullwidth maps printable ASCII to the fullwidth forms (U+FF01..U+FF5E).
func fullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '!' && r <= '~' {
			return r + 0xFEE0
		}
		return r
	}, s)
}

func pctAll(s string, double bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if double {
			fmt.Fprintf(&b, "%%25%02X", c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func pctFirst(s string) string {
	if s == "" {
		return s
	}
	return fmt.Sprintf("%%%02X", s[0]) + s[1:]
}

// padTo pads base with 'x' to exactly n bytes, keeping base as the prefix (so a
// per-case unique suffix in base survives), or truncates when base is longer.
func padTo(base string, n int) string {
	if len(base) >= n {
		return base[:n]
	}
	return base + strings.Repeat("x", n-len(base))
}
