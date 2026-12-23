// Package textsafety is the one definition of "text that is safe to show" shared by the
// server and the CLI. Text written by one party (a secret name, a description, a
// certificate subject, an error from a remote service) is often displayed to another, on a
// terminal, in a log line or in a mail body; a control character or a bidirectional
// formatting character in it can rewrite what that reader sees.
//
// Unsafe runes, for every function here:
//   - every rune for which unicode.IsControl is true: C0 (NUL, ESC, CR, LF, TAB, ...),
//     DEL and C1 (including the single-rune CSI U+009B and NEL U+0085);
//   - the Unicode bidirectional formatting runes (U+202A-202E, U+2066-2069, U+200E,
//     U+200F, U+061C), which are category Cf, so unicode.IsControl misses them;
//   - a byte sequence that is not valid UTF-8.
//
// The package never decides what a secret VALUE may contain: values are stored and
// returned byte for byte. It is for names, labels, free text and messages, at the point
// where they are displayed or written to a line-oriented sink.
//
// Lives under pkg/ (not internal/) so the separate cli module can import it.
package textsafety

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsBidiFormatting reports whether r is a Unicode bidirectional embedding, override,
// isolate or implicit mark, which visually reorders the text around it.
func IsBidiFormatting(r rune) bool {
	switch r {
	case 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // LRE RLE PDF LRO RLO
		0x2066, 0x2067, 0x2068, 0x2069, // LRI RLI FSI PDI
		0x200E, 0x200F, // LRM RLM
		0x061C: // ALM
		return true
	}
	return false
}

// IsUnsafeRune reports whether r must not reach a display unencoded: a control rune or a
// bidi formatting rune. Invalid UTF-8 is a property of the bytes, not of a rune; Line,
// Block and CheckName handle it separately.
func IsUnsafeRune(r rune) bool {
	return unicode.IsControl(r) || IsBidiFormatting(r)
}

// Line returns s made safe for a single-line display: a tab becomes a space, every other
// unsafe rune is removed, and invalid UTF-8 is replaced by U+FFFD. The result never
// contains CR or LF, so it cannot start a new line in a terminal, a log or a mail body.
func Line(s string) string {
	return clean(s, false)
}

// Block is Line for multi-line text: LF and TAB are kept, CR and every other unsafe rune
// are removed, invalid UTF-8 is replaced by U+FFFD.
func Block(s string) string {
	return clean(s, true)
}

func clean(s string, multiline bool) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, IsUnsafeRune) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteRune(utf8.RuneError) // invalid byte: visible placeholder
		case r == '\t':
			if multiline {
				b.WriteByte('\t')
			} else {
				b.WriteByte(' ')
			}
		case r == '\n' && multiline:
			b.WriteByte('\n')
		case IsUnsafeRune(r):
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ErrUnsafeName is returned (wrapped) by CheckName.
var ErrUnsafeName = errors.New("contains a control character, a line break, a bidirectional formatting character or invalid UTF-8")

// CheckName returns an error wrapping ErrUnsafeName when name contains an unsafe rune or
// is not valid UTF-8. It is for identifiers (names a user picks for an object), which are
// rejected rather than rewritten: a silently changed name would no longer match what the
// caller asked for.
func CheckName(name string) error {
	if !utf8.ValidString(name) || strings.ContainsFunc(name, IsUnsafeRune) {
		return ErrUnsafeName
	}
	return nil
}
