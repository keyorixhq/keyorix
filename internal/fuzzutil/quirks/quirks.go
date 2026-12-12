// Package quirks is the one table of "known library quirk" exemptions that the
// round-trip fuzz oracles share (internal/delivery's setup-link MIME and SMTP
// oracles, internal/libconformance's go-mail render oracle). A round-trip oracle
// compares what a library wrote with what a reader reads back; where the library
// or the standard library is known to lose or distort something, the oracle
// accepts exactly that shape and nothing wider. Each of those exemptions used to
// live in the harness that first hit it and was copied by hand into the next, and
// every copy that lagged produced a false positive of its own.
//
// An exemption lives here or nowhere. Every Entry carries the library and the
// version range it was seen in, a reference (public issue or PR, plus the
// registry record), the predicate the oracles call, and a "still true" test
// (quirks_test.go, TestQuirkStillTrue) that drives the real library and FAILS
// when the library stops showing the quirk, so the exemption expires by itself.
// See README.md for how to add one.
//
// What this does NOT verify: that an oracle calls the predicate at the right
// place, or only for the shape it names. The predicates are narrow on purpose
// (each has red/green fixtures); a harness that waives more than its predicate
// says is a harness bug.
//
// Import from test code only.
package quirks

// Entry describes one exemption.
type Entry struct {
	// ID is stable and never reused. TestQuirkStillTrue is keyed by it.
	ID string
	// Library is the module or package that shows the quirk.
	Library string
	// Versions is the range the quirk was observed in. It is a statement about
	// the past; the still-true test is what decides whether it holds today.
	Versions string
	// Description is one line: what the library does and what the oracle
	// accepts because of it.
	Description string
	// Citation is the authority for the behaviour the oracle accepts: an RFC
	// section ("RFC 4648 section 3.5"), or an upstream issue URL, that was
	// checked (RFC text, the Go source tree or module cache, or the public issue
	// itself). Where none could be checked it is exactly TODO-CITATION, never a
	// guess. TestTableIsComplete fails on an empty or malformed value.
	Citation string
	// Refs are public references (issue or PR URLs) for the quirk itself.
	Refs []string
	// KFZ are the registry records (keyorixhq/fuzz-corpus) that led to the entry.
	KFZ []string
	// Uses names the predicate functions of this package that implement it.
	Uses []string
}

// All is the table. Add an entry here, its predicate next to it, its still-true
// check in quirks_test.go and its red/green fixtures in the predicate's test.
var All = []Entry{
	{
		ID:          "ENCODED-WORD-LOOKALIKE",
		Citation:    "RFC 2047 section 2 (syntax of encoded-words; mime.WordEncoder cites it in the Go source)",
		Library:     "mime (WordEncoder, WordDecoder), github.com/wneessen/go-mail",
		Versions:    "go1.27.x; go-mail v0.8.1 to v0.8.2",
		Description: "A plain-ASCII value shaped like an RFC 2047 encoded word is written verbatim, so a reader decodes it (or fails on its charset): a display-spoofing limit, not an injection.",
		Refs:        []string{"https://github.com/keyorixhq/keyorix/pull/4746"},
		KFZ:         []string{"KFZ-2026-175", "KFZ-2026-177", "KFZ-2026-180"},
		Uses:        []string{"EncodedWordLookalike"},
	},
	{
		ID:          "STDLIB-ADDRESS-BACKSLASH",
		Citation:    "https://github.com/golang/go/issues/80592",
		Library:     "net/mail",
		Versions:    "go1.27.x (fixed on Go master)",
		Description: "Address.String Q-encodes a display name holding a backslash but leaves the backslash raw, and ParseAddress then rejects its own output.",
		Refs:        []string{"https://github.com/golang/go/issues/80592"},
		KFZ:         []string{"KFZ-2026-182"},
		Uses:        []string{"StdlibCannotRoundTripAddress"},
	},
	{
		ID:          "GOMAIL-FOLD-AT-SPACES-ONLY",
		Citation:    "https://github.com/wneessen/go-mail/issues/670",
		Library:     "github.com/wneessen/go-mail",
		Versions:    "v0.8.1 to v0.8.2",
		Description: "Header values are folded only at a space, never at a tab, so a word (or tab-joined pieces) longer than 998 octets is written as one over-long line.",
		Refs:        []string{"https://github.com/wneessen/go-mail/issues/670"},
		KFZ:         []string{"KFZ-2026-146", "KFZ-2026-201"},
		Uses:        []string{"UnbreakableHeaderLine"},
	},
	{
		ID:          "TEXTPROTO-FOLDED-ADDRESS-COLLAPSE",
		Citation:    "TODO-CITATION",
		Library:     "net/textproto (behind net/mail), github.com/wneessen/go-mail",
		Versions:    "go1.27.x; go-mail v0.8.2",
		Description: "go-mail may fold a To line inside a quoted local part holding a run of spaces; RFC 5322 unfolding keeps the spaces, net/textproto trims the continuation and joins with one space.",
		Refs:        []string{"https://github.com/wneessen/go-mail/issues/670"},
		KFZ:         []string{"KFZ-2026-194"},
		Uses:        []string{"StdlibCollapsesFoldedAddress"},
	},
	{
		ID:          "GOMAIL-FOLD-WHITESPACE-RUN",
		Citation:    "TODO-CITATION",
		Library:     "github.com/wneessen/go-mail",
		Versions:    "v0.8.2",
		Description: "A fold in a long header value lands inside a run of spaces and the reader sees the run one shorter (a long display name or subject); equal up to folding whitespace.",
		Refs:        []string{"https://github.com/keyorixhq/keyorix/pull/5241"},
		KFZ:         []string{"KFZ-2026-217"},
		Uses:        []string{"NormFolding"},
	},
	{
		ID:          "STDLIB-QP-STALE-CR",
		Citation:    "https://github.com/golang/go/issues/83134",
		Library:     "mime/quotedprintable",
		Versions:    "go1.27.3 to go1.27.4",
		Description: "After a CR, a byte the writer escapes as =XX does not clear the pending-CR flag, so the next LF is swallowed and two lines become one.",
		Refs:        []string{"https://github.com/golang/go/issues/83134"},
		KFZ:         []string{"KFZ-2026-147"},
		Uses:        []string{"QPStaleCRLineBreaks"},
	},
	{
		ID:          "JWT-BASE64URL-SPARE-BITS",
		Citation:    "RFC 4648 section 3.5 (a decoder MAY reject non-zero pad bits; encoding/base64 Strict cites it)",
		Library:     "github.com/golang-jwt/jwt/v5",
		Versions:    "v5.4.0 (default parser, no WithStrictDecoding)",
		Description: "The default parser decodes a base64url signature leniently, so the same signature bytes verify under a spelling that differs only in the spare trailing bits of the last character; the oracle accepts that respelling and nothing else.",
		KFZ:         []string{"KFZ-2026-174"},
		Uses:        []string{"JWTSignatureSpareBitsRespelling"},
	},
	{
		ID:          "STDLIB-URL-LEADING-DOUBLE-SLASH-REPARSE",
		Citation:    "TODO-CITATION",
		Library:     "net/url (behind github.com/pquerna/otp NewKeyFromURL)",
		Versions:    "go1.27.x",
		Description: "A scheme-less, host-less reference whose path starts with a slash pair and whose raw path is not a valid encoding is written by URL.String as a string that parses as an authority, so parse, serialise, parse does not keep the path: a net/url property, not the library's.",
		KFZ:         []string{"KFZ-2026-212"},
		Uses:        []string{"StdlibURLReparseDrift"},
	},
}
