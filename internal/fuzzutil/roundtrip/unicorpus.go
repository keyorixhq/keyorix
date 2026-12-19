package roundtrip

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Seeds are base strings that exercise the folds: plain ASCII, accents in
// composed and decomposed form, special-casing letters, final sigma, dotted
// and dotless i, ligatures and compatibility forms.
var Seeds = []string{
	"alice", "Alice", "AO", "ÄÖ", "zoë", "Straße", "İstanbul", "ISTANBUL", "ıstanbul",
	"ΟΔΟΣ", "οδος", "ΣΑΣ", "ǅ", "ﬁle", "Å", "ｆｕｌｌ", "x²", "ⅷ",
	"prod/db", "team.a-b_c", "a b",
}

var (
	zeroWidth = []rune{0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x00ad}
	bidi      = []rune{0x200e, 0x200f, 0x202a, 0x202e, 0x2066, 0x2069, 0x061c}
	// confusable maps a letter to a look-alike from another script.
	confusable = map[rune]rune{'a': 'а', 'o': 'о', 'e': 'е', 'p': 'р', 'c': 'с', 'i': 'і', 'l': 'ӏ', 'O': 'Ο'}
	separators = []string{".", "/", "\\", "-", "_", ":", " "}
)

// Variants returns the Unicode-aware spellings of s the equality functions
// have to agree on: the four normalisation forms, case variants (including
// Turkish dotted/dotless i and final sigma), invisible and bidi controls,
// confusables, trailing dots/spaces and swapped separators. The result is
// deduplicated, never contains s itself, and is bounded (at most 96 entries).
func Variants(s string) []string {
	seen := map[string]bool{s: true}
	var out []string
	add := func(v string) {
		if len(out) < 96 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, f := range []norm.Form{norm.NFC, norm.NFD, norm.NFKC, norm.NFKD} {
		add(f.String(s))
	}
	add(strings.ToUpper(s))
	add(strings.ToLower(s))
	add(strings.ToTitle(s))
	add(strings.NewReplacer("i", "ı", "I", "İ").Replace(s)) // Turkish
	add(strings.NewReplacer("ı", "i", "İ", "I", "i", "İ").Replace(s))
	add(strings.NewReplacer("σ", "ς", "Σ", "ς").Replace(s))
	add(strings.NewReplacer("ς", "σ", "Σ", "σ").Replace(s))
	for _, r := range zeroWidth {
		add(string(r) + s)
		add(s + string(r))
		add(insertMid(s, string(r)))
	}
	for _, r := range bidi {
		add(string(r) + s)
		add(s + string(r))
	}
	add(strings.Map(func(r rune) rune {
		if c, ok := confusable[r]; ok {
			return c
		}
		return r
	}, s))
	// Mixed script: only the first look-alike letter swapped.
	swapped := false
	add(strings.Map(func(r rune) rune {
		if c, ok := confusable[r]; ok && !swapped {
			swapped = true
			return c
		}
		return r
	}, s))
	add(s + ".")
	add(s + " ")
	add(" " + s)
	add(s + " ")
	add(s + "　")
	for _, sep := range separators {
		for _, from := range separators {
			if from != sep && strings.Contains(s, from) {
				add(strings.ReplaceAll(s, from, sep))
			}
		}
	}
	return out
}

func insertMid(s, ins string) string {
	rs := []rune(s)
	if len(rs) < 2 {
		return s + ins
	}
	h := len(rs) / 2
	return string(rs[:h]) + ins + string(rs[h:])
}
