package libconformance

import (
	"bytes"
	"io"
	"mime/quotedprintable"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/quirks"
)

// TestGoMailFindingLongHeaderWord pins finding LF1-GOMAIL-long-header-word in
// wneessen/go-mail v0.8.1: header values are folded only at spaces, so a subject holding
// one ASCII token longer than the 998-octet line limit (RFC 5322 §2.1.1) is written as a
// single over-long line. A relay may reject or re-wrap such a message. This test goes red
// when go-mail starts breaking such words (for example by RFC 2047-encoding them); then
// delete the GOMAIL-FOLD-AT-SPACES-ONLY entry of internal/fuzzutil/quirks (its still-true
// check goes red at the same time) together with this test.
//
// What this does NOT verify: keyorix reachability. Notification titles and the
// setup-link subject interpolate names whose lengths keyorix bounds well below 990
// octets (see the LF1 report's trace); this only shows the library behaviour.
func TestGoMailFindingLongHeaderWord(t *testing.T) {
	m, err := newGoMailMsg("a@example.com", strings.Repeat("x", 1200), "b")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	longest := 0
	for line := range bytes.SplitSeq(buf.Bytes(), []byte("\r\n")) {
		longest = max(longest, len(line))
	}
	if longest <= 998 {
		t.Fatalf("longest line is now %d octets: finding fixed, remove the exception", longest)
	}
}

// TestGoMailFindingLongHeaderWordWithTabs pins the tab variant of the same finding: go-mail
// folds header values at spaces only, so a subject of tab-joined pieces with no space is
// still written as one over-long line, although a tab is a legal fold point (RFC 5322
// 2.2.3). quirks.UnbreakableHeaderLine must keep waiving it (fuzz-corpus#232). Red when go-mail
// starts folding at tabs.
func TestGoMailFindingLongHeaderWordWithTabs(t *testing.T) {
	subject := strings.Repeat("x", 600) + "\t" + strings.Repeat("x", 600)
	m, err := newGoMailMsg("a@example.com", subject, "b")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	longest := 0
	for line := range bytes.SplitSeq(buf.Bytes(), []byte("\r\n")) {
		longest = max(longest, len(line))
		if len(line) > 998 && !quirks.UnbreakableHeaderLine(line) {
			t.Fatalf("a %d-octet header line with no space is not waived", len(line))
		}
	}
	if longest <= 998 {
		t.Fatalf("longest line is now %d octets: go-mail folds at tabs, remove the tab note", longest)
	}
}

// TestQPFindingStaleCR pins finding LF1-QP-stale-cr in the Go standard library's
// mime/quotedprintable.Writer (go1.27.3): after a '\r', a byte the writer escapes as =XX
// does not clear its pending-CR flag, so the next '\n' is swallowed and two lines become
// one. go-mail's default text/plain encoding is this writer, so keyorix notification
// bodies pass through it. This test goes red when the standard library is fixed; then
// delete the STDLIB-QP-STALE-CR entry of internal/fuzzutil/quirks (its still-true check goes
// red at the same time) together with this test.
func TestQPFindingStaleCR(t *testing.T) {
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
		t.Fatalf("quotedprintable now keeps the line break: finding fixed, remove quirks.QPStaleCRLineBreaks")
	}
	if string(got) != "a\r\n=b" || quirks.QPStaleCRLineBreaks("a\r=\nb") != "a\r\n=b" {
		t.Fatalf("decoded %q; model says %q", got, quirks.QPStaleCRLineBreaks("a\r=\nb"))
	}
}
