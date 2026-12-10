package quirks

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"

	gomail "github.com/wneessen/go-mail"
)

// stillTrue holds, per entry, the check that drives the REAL library and returns
// a reason when the library no longer shows the quirk. TestQuirkStillTrue fails
// for such a reason and tells the reader to delete the entry and its uses, which
// is how an exemption expires by itself (same idea as the mongo moreToCome
// exemption's TestMoreToComeHeartbeatFloodStillReproduces). A failure is not a
// statement that the quirk is acceptable; it says the exemption is no longer
// needed and a stale exemption hides novel findings.
var stillTrue = map[string]func(t *testing.T) (expired string){
	"ENCODED-WORD-LOOKALIKE":            stillEncodedWordLookalike,
	"STDLIB-ADDRESS-BACKSLASH":          stillStdlibAddressBackslash,
	"GOMAIL-FOLD-AT-SPACES-ONLY":        stillGomailFoldAtSpacesOnly,
	"TEXTPROTO-FOLDED-ADDRESS-COLLAPSE": stillTextprotoFoldedAddressCollapse,
	"GOMAIL-FOLD-WHITESPACE-RUN":        stillGomailFoldWhitespaceRun,
	"STDLIB-QP-STALE-CR":                stillStdlibQPStaleCR,
}

func TestQuirkStillTrue(t *testing.T) {
	for _, e := range All {
		t.Run(e.ID, func(t *testing.T) {
			check, ok := stillTrue[e.ID]
			if !ok {
				t.Fatalf("entry %s has no still-true check: an exemption must carry its expiry test", e.ID)
			}
			if why := check(t); why != "" {
				t.Fatalf("quirk %s (%s) no longer reproduces: %s.\nThe exemption is no longer needed: delete the entry from quirks.All, its predicate %v, its stillTrue check and every use of the predicate in the fuzz oracles (rg 'quirks\\.')",
					e.ID, e.Library, why, e.Uses)
			}
		})
	}
}

// TestTableIsComplete is the rule for adding an entry, machine-checked: a unique
// ID, a library, a version range, a description, a public reference AND a
// registry record, a still-true check, and predicates that exist and name the
// entry in their doc comment.
func TestTableIsComplete(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "predicates.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]string{}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Doc != nil {
			docs[fd.Name.Name] = strings.Join(strings.Fields(fd.Doc.Text()), " ")
		}
	}
	seen := map[string]bool{}
	for _, e := range All {
		if e.ID == "" || seen[e.ID] {
			t.Fatalf("entry ID %q is empty or duplicated", e.ID)
		}
		seen[e.ID] = true
		if e.Library == "" || e.Versions == "" || e.Description == "" {
			t.Errorf("%s: library, versions and description are all required", e.ID)
		}
		if len(e.Refs) == 0 || len(e.KFZ) == 0 {
			t.Errorf("%s: an exemption needs a reference (Refs) and its registry record (KFZ)", e.ID)
		}
		for _, r := range e.Refs {
			if !strings.HasPrefix(r, "https://github.com/") {
				t.Errorf("%s: reference %q is not a GitHub URL", e.ID, r)
			}
		}
		for _, k := range e.KFZ {
			if !strings.HasPrefix(k, "KFZ-2026-") {
				t.Errorf("%s: registry record %q is not a KFZ id", e.ID, k)
			}
		}
		if stillTrue[e.ID] == nil {
			t.Errorf("%s: no still-true check in stillTrue", e.ID)
		}
		if len(e.Uses) == 0 {
			t.Errorf("%s: names no predicate", e.ID)
		}
		for _, u := range e.Uses {
			doc, ok := docs[u]
			if !ok {
				t.Errorf("%s: predicate %s is not a function documented in predicates.go", e.ID, u)
			} else if !strings.Contains(doc, "Entry "+e.ID) {
				t.Errorf("%s: doc comment of %s does not say \"Entry %s\"", e.ID, u, e.ID)
			}
		}
	}
	for id := range stillTrue {
		if !seen[id] {
			t.Errorf("stillTrue has a check for %s, which is not in All", id)
		}
	}
}

// renderRaw renders the message shape the oracles render (internal/notifychan's
// EmailSink and internal/delivery's setup-link mailer): From, To, Subject, one
// text/plain body.
func renderRaw(t *testing.T, rcpt, subject string) ([]byte, bool) {
	t.Helper()
	m := gomail.NewMsg()
	if err := m.From("keyorix@example.com"); err != nil {
		t.Fatalf("harness: From: %v", err)
	}
	if err := m.To(rcpt); err != nil {
		return nil, false
	}
	m.Subject(subject)
	m.SetBodyString(gomail.TypeTextPlain, "b")
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		return nil, false
	}
	return buf.Bytes(), true
}

func longestLine(raw []byte) int {
	longest := 0
	for line := range bytes.SplitSeq(raw, []byte("\r\n")) {
		longest = max(longest, len(line))
	}
	return longest
}

func stillEncodedWordLookalike(t *testing.T) string {
	// The shapes of KFZ-2026-175 (whitespace in charset and text) and 177/180
	// (empty charset, a question mark as the text), built here from parts.
	for _, shape := range []string{"=?" + " " + "?B??=", "=?" + "?q?" + "??" + "?="} {
		raw, ok := renderRaw(t, "a@example.com", shape)
		if !ok {
			return "go-mail rejects the lookalike subject " + shape
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("harness: %v", err)
		}
		got := msg.Header.Get("Subject")
		if strings.TrimSpace(got) != shape {
			return "go-mail now encodes a plain-ASCII lookalike subject instead of writing it verbatim (header " + got + ")"
		}
		dec, err := new(mime.WordDecoder).DecodeHeader(got)
		if err == nil && dec == got {
			return "mime.WordDecoder now reads the lookalike " + shape + " as plain text"
		}
	}
	return ""
}

func stillStdlibAddressBackslash(t *testing.T) string {
	want := &mail.Address{Name: "é\\", Address: "a@example.com"}
	if _, err := mail.ParseAddress(want.String()); err == nil {
		return "net/mail now parses back what Address.String writes for a non-ASCII display name holding a backslash"
	}
	if !StdlibCannotRoundTripAddress(want, want.String()) {
		return "the predicate no longer recognises the library's own rendering"
	}
	return ""
}

func stillGomailFoldAtSpacesOnly(t *testing.T) string {
	for name, subject := range map[string]string{
		"one long word":    strings.Repeat("x", 1200),
		"tab-joined words": strings.Repeat("x", 600) + "\t" + strings.Repeat("x", 600),
	} {
		raw, ok := renderRaw(t, "a@example.com", subject)
		if !ok {
			t.Fatalf("harness: %s did not render", name)
		}
		if longestLine(raw) <= 998 {
			return "go-mail now keeps a header line within 998 octets for " + name
		}
		for line := range bytes.SplitSeq(raw, []byte("\r\n")) {
			if len(line) > 998 && !UnbreakableHeaderLine(line) {
				t.Fatalf("a %d-octet header line is not recognised by UnbreakableHeaderLine for %s", len(line), name)
			}
		}
	}
	return ""
}

func stillTextprotoFoldedAddressCollapse(t *testing.T) string {
	// A quoted local part ending in two spaces, long enough that go-mail folds the
	// To line between them. The right length depends on go-mail's fold width, so
	// scan a range instead of pinning one number.
	for n := 1; n <= 120; n++ {
		rcpt := `"` + strings.Repeat("a", n) + `  "@example.test`
		want, err := mail.ParseAddress(rcpt)
		if err != nil {
			t.Fatalf("harness: %v", err)
		}
		raw, ok := renderRaw(t, rcpt, "s")
		if !ok {
			continue
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			continue
		}
		tos, err := msg.Header.AddressList("To")
		if err != nil || len(tos) != 1 || tos[0].Address == want.Address {
			continue
		}
		if StdlibCollapsesFoldedAddress(want, tos[0], raw) {
			return ""
		}
	}
	return "no quoted local part of 1 to 120 characters ending in two spaces is folded by go-mail and read back with fewer spaces by net/mail any more"
}

func stillGomailFoldWhitespaceRun(t *testing.T) string {
	// A long display name with a run of spaces: scan the position of the run so one
	// of them lands on go-mail's fold point.
	for lead := 1; lead <= 80; lead++ {
		name := strings.Repeat("a", lead) + "    " + strings.Repeat("b", 60)
		rcpt := (&mail.Address{Name: name, Address: "a@example.com"}).String()
		raw, ok := renderRaw(t, rcpt, "s")
		if !ok {
			continue
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			continue
		}
		tos, err := msg.Header.AddressList("To")
		if err != nil || len(tos) != 1 {
			continue
		}
		if tos[0].Name != name && NormFolding(tos[0].Name) == NormFolding(name) {
			return ""
		}
	}
	return "no long display name with a run of spaces comes back from go-mail and net/mail with a shorter run any more"
}

func stillStdlibQPStaleCR(t *testing.T) string {
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	if _, err := w.Write([]byte("a\r=\nb")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(quotedprintable.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) == "a\r\n=\r\nb" {
		return "mime/quotedprintable now keeps the line break after a CR and an escaped byte"
	}
	if string(got) != "a\r\n=b" || QPStaleCRLineBreaks("a\r=\nb") != "a\r\n=b" {
		t.Fatalf("decoded %q; model says %q", got, QPStaleCRLineBreaks("a\r=\nb"))
	}
	return ""
}
