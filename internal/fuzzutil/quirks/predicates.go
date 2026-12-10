package quirks

import (
	"bytes"
	"net/mail"
	"regexp"
	"strings"
)

// encodedWordLookalike matches an RFC 2047 encoded word. mime.WordEncoder
// leaves a plain-ASCII value of that shape unencoded, so a reader decodes it.
//
// The charset and text parts may hold whitespace: mime.WordDecoder.DecodeHeader
// takes "=? ?B??=" for an encoded word too (and fails on its charset), so a
// pattern that excludes whitespace misses that shape. The encoded text may hold
// "?" too: the decoder ends the word at the first "?=" after the encoding, so
// "=??q???=" (empty charset, text "?") is an encoded word as well, and the text
// part is therefore lazy. The word does not cross a line break: mime.WordEncoder
// encodes any value holding a control byte, so a lookalike spanning CR or LF
// never reaches a header verbatim, and exempting it would switch off the
// subject check for exactly the CRLF / header-injection input class.
var encodedWordLookalike = regexp.MustCompile(`=\?[^?\r\n]*\?[bBqQ]\?[^\r\n]*?\?=`)

// EncodedWordLookalike reports whether s contains something mime.WordDecoder
// takes for an RFC 2047 encoded word. Entry ENCODED-WORD-LOOKALIKE.
func EncodedWordLookalike(s string) bool { return encodedWordLookalike.MatchString(s) }

// StdlibCannotRoundTripAddress reports whether header is exactly what net/mail
// formats for want and net/mail itself cannot parse that text back. It is false
// for any header the standard library can read, and for any header that differs
// from the library's own rendering. Entry STDLIB-ADDRESS-BACKSLASH.
func StdlibCannotRoundTripAddress(want *mail.Address, header string) bool {
	if want == nil || !strings.Contains(want.Name, `\`) {
		return false
	}
	if header != want.String() {
		return false
	}
	_, err := mail.ParseAddress(header)
	return err != nil
}

var headerNamePrefix = regexp.MustCompile(`^[!-9;-~]+: `)

// UnbreakableHeaderLine reports whether an over-long header line is the known
// go-mail case: it folds header values only at spaces (never at a tab), so one
// word longer than the line limit, or tab-joined pieces with no space, is
// written as one over-long line. A line is that case when, after the leading
// fold whitespace or the "Name: " prefix, it holds no space: go-mail had no fold
// point to use. A tab inside the line does not make it a new defect. A long line
// that still contains a space, or any long body line, is a new defect. Entry
// GOMAIL-FOLD-AT-SPACES-ONLY.
func UnbreakableHeaderLine(line []byte) bool {
	rest := bytes.TrimLeft(line, " \t")
	if len(rest) == len(line) {
		loc := headerNamePrefix.FindIndex(line)
		if loc == nil {
			return false
		}
		rest = line[loc[1]:]
	}
	return !bytes.Contains(rest, []byte(" "))
}

// StdlibCollapsesFoldedAddress reports whether the To field in raw is folded and,
// unfolded as RFC 5322 section 2.2.3 says (remove only the CRLF), parses to
// exactly want AND net/textproto's reading (trim each line, join with one space)
// parses to exactly got. A header that does not itself encode want, a got that
// textproto would not produce from it, or an unfolded header, is not waived.
// Entry TEXTPROTO-FOLDED-ADDRESS-COLLAPSE.
func StdlibCollapsesFoldedAddress(want, got *mail.Address, raw []byte) bool {
	if want == nil || got == nil || want.Address == got.Address {
		return false
	}
	head, _, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return false
	}
	var lines []string
	inTo := false
	for l := range strings.SplitSeq(string(head), "\r\n") {
		cont := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
		switch {
		case inTo && cont:
			lines = append(lines, l)
		case inTo:
			inTo = false
		case lines == nil && strings.HasPrefix(l, "To:"):
			lines, inTo = []string{strings.TrimPrefix(l, "To:")}, true
		}
	}
	if len(lines) < 2 {
		return false // not folded
	}
	rfc, err := mail.ParseAddress(strings.TrimSpace(strings.Join(lines, "")))
	if err != nil || rfc.Address != want.Address {
		return false
	}
	trimmed := make([]string, len(lines))
	for i, l := range lines {
		trimmed[i] = strings.TrimSpace(l)
	}
	tp, err := mail.ParseAddress(strings.Join(trimmed, " "))
	return err == nil && tp.Address == got.Address
}

var foldingWS = regexp.MustCompile(`[ \t]+`)

// NormFolding compares text up to folding whitespace: runs of space and tab
// become one space and the ends are trimmed. Entry GOMAIL-FOLD-WHITESPACE-RUN.
func NormFolding(s string) string { return strings.TrimSpace(foldingWS.ReplaceAllString(s, " ")) }

// QPStaleCRLineBreaks returns s as mime/quotedprintable.Writer actually carries
// its line breaks: Write sets a pending-CR flag on '\r' so that a following '\n'
// is not doubled, and clears it on every byte copied literally, but not on a byte
// it has to escape as =XX. So "\r", an escaped byte (control, '=', non-ASCII),
// then "\n" loses that "\n": "a\r=\nb" decodes as "a\r\n=b". An oracle accepts a
// body only as this exact output, so any other body change still fails. Entry
// STDLIB-QP-STALE-CR.
func QPStaleCRLineBreaks(s string) string {
	var sb strings.Builder
	cr := false
	for i := range len(s) {
		b := s[i]
		switch {
		case b == '\n' && cr:
			cr = false
		case b == '\r' || b == '\n':
			sb.WriteString("\r\n")
			cr = b == '\r'
		case (b >= '!' && b <= '~' && b != '=') || b == ' ' || b == '\t':
			sb.WriteByte(b)
			cr = false
		default:
			sb.WriteByte(b) // escaped as =XX; the pending CR survives
		}
	}
	return sb.String()
}
