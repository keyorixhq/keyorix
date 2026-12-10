package libconformance

import (
	"fmt"
	"net/mail"
	"strings"
	"testing"
)

// The shapes below are the ones the registry records name, built here from parts
// (no input bytes are copied from a record). Each runs through the whole O1-O5
// oracle, so the test is red when the oracle's exemption for that quirk is missing
// or too narrow, and green when the shared table (internal/fuzzutil/quirks) covers it.
// The table's own fixtures prove the predicates; these prove the oracle uses them.

// KFZ-2026-175, 177, 180: a plain-ASCII subject shaped like an encoded word reaches
// the header verbatim and the reader decodes it or fails on its charset.
func TestGoMailRenderOracle_EncodedWordLookalikeSubjects(t *testing.T) {
	for name, subject := range map[string]string{
		"whitespace charset and text (KFZ-2026-175)":   "=?" + " " + "?B??=",
		"empty charset, question mark text (177)":      "=?" + "?q?" + "??" + "?=",
		"empty charset, question marks text (180)":     "=?" + "?q?" + "???" + "?=",
		"lookalike embedded in a longer subject":       "Set up your =?" + "?q?" + "??" + "?= access",
		"lookalike with a line break in the text part": "=?x?q?a\r\nb?=",
	} {
		t.Run(name, func(t *testing.T) {
			checkGoMailRender(t, "alice@example.com", subject, "body", newGoMailMsg)
		})
	}
}

// KFZ-2026-182: a display name holding a non-ASCII byte and a backslash is
// Q-encoded by net/mail with the backslash left raw, which net/mail then rejects.
func TestGoMailRenderOracle_StdlibBackslashDisplayName(t *testing.T) {
	rcpt := (&mail.Address{Name: "é\\", Address: "alice@example.com"}).String()
	checkGoMailRender(t, rcpt, "s", "b", newGoMailMsg)
}

// KFZ-2026-194: a quoted local part ending in two spaces, long enough that go-mail
// folds the To line between them, comes back from net/textproto with one space. The
// fold width is go-mail's, so scan the length instead of pinning one number. The
// setup-link oracle waives this since keyorix#4966; this oracle did not.
func TestGoMailRenderOracle_FoldedQuotedLocalPart(t *testing.T) {
	for n := 1; n <= 120; n++ {
		rcpt := `"` + strings.Repeat("a", n) + `  "@example.test`
		if _, err := mail.ParseAddress(rcpt); err != nil {
			t.Fatalf("harness: %q does not parse: %v", rcpt, err)
		}
		t.Run(fmt.Sprintf("local part of %d characters", n), func(t *testing.T) {
			checkGoMailRender(t, rcpt, "s", "b", newGoMailMsg)
		})
	}
}

// KFZ-2026-217: a fold inside a run of spaces of a long display name comes back one
// space shorter. Scan the position of the run so one lands on the fold point.
func TestGoMailRenderOracle_FoldedDisplayNameWhitespaceRun(t *testing.T) {
	for lead := 1; lead <= 80; lead++ {
		name := strings.Repeat("a", lead) + "    " + strings.Repeat("b", 60)
		rcpt := (&mail.Address{Name: name, Address: "alice@example.com"}).String()
		t.Run(fmt.Sprintf("run after %d characters", lead), func(t *testing.T) {
			checkGoMailRender(t, rcpt, "s", "b", newGoMailMsg)
		})
	}
}
