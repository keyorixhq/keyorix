package quirks

import (
	"net/mail"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Red/green fixtures: for each shape a registry record names, the pattern as it
// stood before that record's fix does NOT match it (red) and the shared predicate
// does (green). The shapes are built here from parts; no bytes come from the
// records. The legacy patterns are the ones in the git history of the two
// harnesses (e200049bc, dcd01edfa, afa1cc219, 522d660bf).
func TestEncodedWordLookalike_FixturesRedOldGreenNew(t *testing.T) {
	t.Parallel()
	var (
		// before KFZ-2026-175: whitespace excluded from charset and text
		legacyNoWhitespace = regexp.MustCompile(`=\?[^?\s]*\?[bBqQ]\?[^?\s]*\?=`)
		// before KFZ-2026-177 and 180: "?" excluded from the text
		legacyNoQuestionMark = regexp.MustCompile(`=\?[^?]*\?[bBqQ]\?[^?]*\?=`)
	)
	for _, tc := range []struct {
		name   string
		record string
		shape  string
		legacy *regexp.Regexp
	}{
		{"whitespace in charset and text", "KFZ-2026-175", "=?" + " " + "?B??=", legacyNoWhitespace},
		{"empty charset, question mark as text", "KFZ-2026-177", "=?" + "?q?" + "??" + "?=", legacyNoQuestionMark},
		{"empty charset, question marks, Subject copy", "KFZ-2026-180", "=?" + "?q?" + "???" + "?=", legacyNoQuestionMark},
	} {
		assert.False(t, tc.legacy.MatchString(tc.shape), "%s (%s): the old pattern must miss this shape, else the fixture proves nothing", tc.name, tc.record)
		assert.True(t, EncodedWordLookalike(tc.shape), "%s (%s): the shared predicate must match", tc.name, tc.record)
		assert.True(t, EncodedWordLookalike("Set up your "+tc.shape+" access"), "%s (%s): embedded in a longer value", tc.name, tc.record)
	}
}

func TestEncodedWordLookalike_Negatives(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"", "plain subject", "=?utf-8?x?abc?=", "=?utf-8?q?unterminated", "?q?abc?=", "=?utf-8?b", "a ? b ?= c",
	} {
		assert.False(t, EncodedWordLookalike(s), "%q is not encoded-word shaped", s)
	}
}

// A lookalike that spans a line break is not exempt: go-mail never writes one
// verbatim (it encodes any value holding a control byte), so the oracle must
// keep judging it.
func TestEncodedWordLookalike_LineBreakIsNotExempt(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"=?x?q?a\r\nb?=", "=?x?q?a\nBcc: x@y.z\nb?=", "=?x?q?a\rb?=", "=?x\n?q?ab?=", "=?x?q\r?ab?=",
	} {
		assert.False(t, EncodedWordLookalike(s), "%q spans a line break", s)
	}
}

func TestStdlibCannotRoundTripAddress_Fixtures(t *testing.T) {
	t.Parallel()
	// KFZ-2026-182 shape: a non-ASCII byte and a backslash in the display name.
	want := &mail.Address{Name: "é\\", Address: "a@example.com"}
	assert.True(t, StdlibCannotRoundTripAddress(want, want.String()), "the library's own rendering that it cannot read back")
	assert.False(t, StdlibCannotRoundTripAddress(want, want.String()+" "), "a header that differs from the library's rendering is not waived")
	assert.False(t, StdlibCannotRoundTripAddress(want, "x@example.com"), "a different address is not waived")
	assert.False(t, StdlibCannotRoundTripAddress(nil, "a@example.com"))
	plain := &mail.Address{Name: "Alice", Address: "a@example.com"}
	assert.False(t, StdlibCannotRoundTripAddress(plain, plain.String()), "no backslash in the name: the standard library reads it back")
	asciiBackslash := &mail.Address{Name: `a\b`, Address: "a@example.com"}
	assert.False(t, StdlibCannotRoundTripAddress(asciiBackslash, asciiBackslash.String()), "ASCII backslash is quoted, not Q-encoded: readable")
}

// TestUnbreakableHeaderLine_SpaceIsTheOnlyFoldPoint: a long line holding a space
// is a new defect, one holding only tabs is the known go-mail limit
// (KFZ-2026-146 and 201).
func TestUnbreakableHeaderLine_SpaceIsTheOnlyFoldPoint(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 600)
	for _, tc := range []struct {
		name string
		line string
		want bool
	}{
		{"single word", "Subject: " + long + long, true},
		{"continuation word", " " + long + long, true},
		{"tabs only", " " + long + "\t" + long, true},
		{"a space inside", " " + long + " " + long, false},
		{"space and tab", " " + long + "\t" + long + " " + long, false},
		{"a body line, no header name", long + long, false},
	} {
		if got := UnbreakableHeaderLine([]byte(tc.line)); got != tc.want {
			t.Errorf("%s: UnbreakableHeaderLine = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestStdlibCollapsesFoldedAddress pins the waiver for KFZ-2026-194 to its exact
// shape: a folded To line that, unfolded as RFC 5322 section 2.2.3 says, encodes
// the recipient exactly, while net/textproto's reading of it differs.
func TestStdlibCollapsesFoldedAddress(t *testing.T) {
	t.Parallel()
	want := &mail.Address{Address: "aaaa  @example.test"}
	oneSpace := &mail.Address{Address: "aaaa @example.test"}
	folded := []byte("Date: x\r\nTo: <\"aaaa \r\n \"@example.test>\r\nSubject: s\r\n\r\nbody")
	unfolded := []byte("Date: x\r\nTo: <\"aaaa  \"@example.test>\r\nSubject: s\r\n\r\nbody")
	foldedInBody := []byte("Date: x\r\nTo: <a@example.test>\r\n\r\nTo: z\r\n y")
	foldedOtherAddress := []byte("Date: x\r\nTo: <\"aaab \r\n \"@example.test>\r\nSubject: s\r\n\r\nbody")
	foldedInDisplayName := []byte("Date: x\r\nTo: \"Long Name\"\r\n <a@example.test>\r\nSubject: s\r\n\r\nbody")

	assert.True(t, StdlibCollapsesFoldedAddress(want, oneSpace, folded), "folded To, textproto lost one space")
	assert.False(t, StdlibCollapsesFoldedAddress(want, oneSpace, unfolded), "an unfolded To line is not this defect")
	assert.False(t, StdlibCollapsesFoldedAddress(want, oneSpace, foldedInBody), "a fold after the header block does not count")
	assert.False(t, StdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaab @example.test"}, folded), "a non-whitespace difference still fails")
	assert.False(t, StdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa  @example.test"}, folded), "equal addresses need no waiver")
	assert.False(t, StdlibCollapsesFoldedAddress(nil, oneSpace, folded))
	assert.False(t, StdlibCollapsesFoldedAddress(want, nil, folded))

	// The waiver is a positive check on the header: shapes net/textproto cannot
	// produce, or a header that does not itself encode want, still fail.
	assert.False(t, StdlibCollapsesFoldedAddress(want, &mail.Address{Address: "a aaa @example.test"}, folded), "a space in a different position")
	assert.False(t, StdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa   @example.test"}, folded), "an added space, which textproto never produces")
	assert.False(t, StdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa@example.test"}, folded), "every space dropped")
	assert.False(t, StdlibCollapsesFoldedAddress(want, oneSpace, foldedOtherAddress), "the folded header unfolds to a different address")
	assert.False(t, StdlibCollapsesFoldedAddress(
		&mail.Address{Address: "a  b@example.test"}, &mail.Address{Address: "a b@example.test"}, foldedInDisplayName),
		"a fold in the display name does not excuse a changed address")
}

// TestStdlibCollapsesFoldedAddressUnicodeSpace pins the trim: net/textproto strips
// only space and tab from a continuation line, so a Unicode space (U+2000) that
// ends a folded line survives the read and stays in the address. A predicate that
// trims with unicode.IsSpace models a collapse textproto never performs and
// misses this header.
func TestStdlibCollapsesFoldedAddressUnicodeSpace(t *testing.T) {
	t.Parallel()
	want := &mail.Address{Address: "aaaa   @example.test"}
	got := &mail.Address{Address: "aaaa  @example.test"}
	folded := []byte("Date: x\r\nTo: <\"aaaa  \r\n \"@example.test>\r\nSubject: s\r\n\r\nbody")
	foldedLeading := []byte("Date: x\r\nTo: <\"aaaa \r\n   \"@example.test>\r\nSubject: s\r\n\r\nbody")

	assert.True(t, StdlibCollapsesFoldedAddress(want, got, folded), "U+2000 before the fold is kept by textproto")
	assert.False(t, StdlibCollapsesFoldedAddress(want, &mail.Address{Address: "aaaa  @example.test"}, folded),
		"a dropped U+2000 is not textproto's doing")
	assert.True(t, StdlibCollapsesFoldedAddress(
		&mail.Address{Address: "aaaa    @example.test"}, &mail.Address{Address: "aaaa   @example.test"}, foldedLeading),
		"U+2000 at the start of the continuation line is kept by textproto")
}

// TestNormFolding_Fixtures: KFZ-2026-217 compared a display name byte for byte; a
// fold inside a run of spaces comes back one shorter. Equal up to folding
// whitespace, but not up to anything else.
func TestNormFolding_Fixtures(t *testing.T) {
	t.Parallel()
	assert.NotEqual(t, "aa    bb", "aa   bb", "the byte comparison the old oracle made is red on the folded name")
	assert.Equal(t, NormFolding("aa    bb"), NormFolding("aa   bb"), "a shorter run is the same name")
	assert.Equal(t, "a b c", NormFolding("  a \t b\t\tc "))
	assert.NotEqual(t, NormFolding("ab"), NormFolding("a b"), "a removed or added word break is a real difference")
	assert.NotEqual(t, NormFolding("a b"), NormFolding("a c"))
}

func TestQPStaleCRLineBreaks_Fixtures(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "a\r\n=b", QPStaleCRLineBreaks("a\r=\nb"), "CR, escaped byte, LF: the LF is lost")
	assert.Equal(t, "a\r\nb", QPStaleCRLineBreaks("a\r\nb"), "a plain CRLF is kept once")
	assert.Equal(t, "a\r\nb", QPStaleCRLineBreaks("a\rb"), "a lone CR is a line break")
	assert.Equal(t, "a\r\n\r\nb", QPStaleCRLineBreaks("a\n\nb"), "LF alone is a line break")
}

// TestJWTSignatureSpareBitsRespelling_Positive: KFZ-2026-174 shape, built from
// parts: the same header and payload and a signature whose last character differs
// in its spare bits only.
func TestJWTSignatureSpareBitsRespelling_Positive(t *testing.T) {
	t.Parallel()
	hp := "aGVhZGVy" + "." + "cGF5bG9hZA"
	sig := strings.Repeat("A", 85) // 85 characters carry 510 bits of 512: 86 would be the ES256 length
	want := hp + "." + strings.Repeat("A", 85) + "A"
	got := hp + "." + strings.Repeat("A", 85) + "B" // low spare bit set
	assert.NotEqual(t, want, got)
	assert.True(t, JWTSignatureSpareBitsRespelling(got, want), "a spare-bit respelling of the same signature bytes")
	assert.True(t, JWTSignatureSpareBitsRespelling(want, want), "identical tokens")
	_ = sig
}

func TestJWTSignatureSpareBitsRespelling_Negatives(t *testing.T) {
	t.Parallel()
	hp := "aGVhZGVy" + "." + "cGF5bG9hZA"
	base := strings.Repeat("A", 85)
	want := hp + "." + base + "A"
	for name, got := range map[string]string{
		"a real bit of the signature changed":    hp + "." + base[:40] + "B" + base[41:] + "A",
		"the last character carries a real bit":  hp + "." + strings.Repeat("A", 85) + "g",
		"payload changed":                        "aGVhZGVy.cGF5bG9hZB." + base + "A",
		"header changed":                         "aGVhZGVz.cGF5bG9hZA." + base + "A",
		"signature one character longer":         hp + "." + base + "AA",
		"signature one character shorter":        hp + "." + base[:84] + "A",
		"line break inside the signature":        hp + "." + base[:40] + "\n" + base[41:] + "A",
		"line break replaces the last character": hp + "." + base + "\n",
		"two segments only":                      "aGVhZGVy.cGF5bG9hZA",
		"not base64url":                          hp + "." + base[:84] + "!A",
		"empty":                                  "",
		"whole-group length has no spare bits":   hp + "." + strings.Repeat("A", 84) + "." + "x",
	} {
		assert.False(t, JWTSignatureSpareBitsRespelling(got, want), "%s must not be waived", name)
	}
	// 84 characters = 21 whole groups: no spare bits, so a last-character change is a real change.
	w84, g84 := hp+"."+strings.Repeat("A", 84), hp+"."+strings.Repeat("A", 83)+"B"
	assert.False(t, JWTSignatureSpareBitsRespelling(g84, w84), "a signature of whole 4-character groups has no spare bits")
}
