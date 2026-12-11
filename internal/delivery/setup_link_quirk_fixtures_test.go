package delivery

import (
	"fmt"
	"strings"
	"testing"
)

// The shapes below are the ones the registry records name, built here from parts
// (no input bytes are copied from a record). Each runs through the whole M1-M6
// oracle, so the test is red when the oracle's exemption for that quirk is missing
// or too narrow, and green when the shared table (internal/fuzzutil/quirks) covers
// it. The table's own fixtures prove the predicates; these prove the oracle uses them.

func checkFixture(t *testing.T, req SetupLinkRequest) {
	t.Helper()
	raw, err := buildSetupLinkRaw(req)
	if err != nil {
		t.Fatalf("harness: buildMessage rejected %q: %v", req.RecipientEmail, err)
	}
	checkSetupLinkMessage(t, raw, req)
}

// KFZ-2026-175, 177: an install name shaped like an encoded word lands in the
// subject verbatim and the reader decodes it or fails on its charset.
func TestSetupLinkOracle_EncodedWordLookalikeInstallName(t *testing.T) {
	for name, install := range map[string]string{
		"whitespace charset and text (KFZ-2026-175)": "=?" + " " + "?B??=",
		"empty charset, question mark text (177)":    "=?" + "?q?" + "??" + "?=",
		"lookalike with a line break in the text":    "=?x?q?a\r\nb?=",
	} {
		t.Run(name, func(t *testing.T) {
			checkFixture(t, SetupLinkRequest{RecipientEmail: "alice@example.com", InstallName: install, Link: "https://k.example/s"})
		})
	}
}

// KFZ-2026-182: net/mail Q-encodes a display name with a non-ASCII byte and a
// backslash and cannot read its own output.
func TestSetupLinkOracle_StdlibBackslashDisplayName(t *testing.T) {
	checkFixture(t, SetupLinkRequest{RecipientEmail: "alice@example.com", DisplayName: "é\\", Link: "https://k.example/s"})
}

// KFZ-2026-194: a quoted local part ending in two spaces, long enough that go-mail
// folds the To line between them. Scan the length: the fold width is go-mail's.
func TestSetupLinkOracle_FoldedQuotedLocalPart(t *testing.T) {
	for n := 1; n <= 120; n++ {
		rcpt := `"` + strings.Repeat("a", n) + `  "@example.test`
		t.Run(fmt.Sprintf("local part of %d characters", n), func(t *testing.T) {
			checkFixture(t, SetupLinkRequest{RecipientEmail: rcpt, Link: "https://k.example/s"})
		})
	}
}

// KFZ-2026-146, 201: an unbreakable word in the subject is written as one over-long
// line; the oracle waives a header line with no space and nothing else.
func TestSetupLinkOracle_UnbreakableSubjectWord(t *testing.T) {
	for name, install := range map[string]string{
		"one word over 998 octets": strings.Repeat("x", 1100),
		"tab-joined words":         strings.Repeat("x", 600) + "\t" + strings.Repeat("x", 600),
	} {
		t.Run(name, func(t *testing.T) {
			checkFixture(t, SetupLinkRequest{RecipientEmail: "alice@example.com", InstallName: install, Link: "https://k.example/s"})
		})
	}
}
