package libconformance

import (
	"bytes"
	"io"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"

	gomail "github.com/wneessen/go-mail"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/quirks"
)

// FuzzGoMailRenderRoundTrip pins what keyorix relies on when wneessen/go-mail renders a
// message from caller data. internal/notifychan's EmailSink.send builds exactly this
// shape: To(ev.Email), Subject(ev.Title), one text/plain body from ev.Message, and
// internal/delivery's setup-link mailer does the same with an install name in the
// subject. Titles and messages embed user-chosen names and free text, so the rendered
// bytes must carry them as data, never as message structure.
//
//   - O1 HEADER SET: the rendered message has exactly the header fields a benign message
//     has, each once. An extra field (an injected Bcc:, a second Subject:) fails.
//   - O2 ADDRESS: when To accepts the recipient, the To header parses back to exactly
//     that one address (same addr-spec, same display name), and the envelope recipient
//     (GetRecipients, what RCPT TO sends) parses back to the same addr-spec and has no
//     CR, LF or NUL.
//   - O3 SUBJECT: the Subject header decodes (RFC 2047) back to the subject, up to
//     folding whitespace (runs of space/tab compare as one space, ends trimmed).
//     Plain-ASCII subjects that themselves look like encoded words are a named
//     exception (quirks.EncodedWordLookalike): mime.WordEncoder leaves them unencoded,
//     so a reader decodes them. That is a display-spoofing limit, not an injection.
//   - O4 BODY: the quoted-printable body decodes back to the body, with every line
//     break as CRLF.
//   - O5 SMTP FRAMING: the whole message uses CRLF only (no bare CR or LF, the
//     precondition for SMTP smuggling), has no NUL, and no line over 998 octets
//     (RFC 5322 §2.1.1).
//
// What this does NOT verify: SMTP DATA dot-stuffing and the wire dialogue (go-mail's
// smtp client, which this target never dials); multipart/alternative bodies (the
// setup-link mailer's HTML part); DKIM, S/MIME, attachments; Date and Message-ID
// values; display rendering of non-ASCII names; whether a real SMTP server accepts a
// quoted local part or a non-ASCII address (the envelope check is a parse round-trip,
// not SMTPUTF8 conformance). Inputs are capped at 4 KiB each.
func FuzzGoMailRenderRoundTrip(f *testing.F) {
	for _, s := range [][3]string{
		{"alice@example.com", "Access request for project payments", "bob asked for read access.\n\nOpen in Keyorix: https://k/x\n\n— Keyorix\n"},
		{"Alice <alice@example.com>", "Set up your Keyorix access", "line1\r\nline2\n"},
		{"alice@example.com", "a\r\nBcc: evil@example.com", "x"},
		{"alice@example.com\r\nBcc: evil@example.com", "s", "b"},
		{`"a> NOTIFY=NEVER"@example.com`, "s", "b"},
		{"=?utf-8?q?=E2=9C=93?= <a@example.com>", "=?utf-8?q?spoof?=", "b"},
		{"alice@example.com", strings.Repeat("x", 1200), "y"},
		{"alice@example.com", "ünïcödé " + strings.Repeat("é", 200), "body\r.\n.\r\n..\n"},
		{"alice@example.com", "tab\there  double  space", strings.Repeat("z", 2000)},
		{"a@[127.0.0.1]", "", ""},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, rcpt, subject, body string) {
		if len(rcpt) > 4<<10 || len(subject) > 4<<10 || len(body) > 4<<10 {
			return
		}
		checkGoMailRender(t, rcpt, subject, body, newGoMailMsg)
	})
}

// newGoMailMsg is the seam a red-proof swaps: it renders the notifychan shape.
var newGoMailMsg = func(rcpt, subject, body string) (*gomail.Msg, error) {
	m := gomail.NewMsg()
	if err := m.From("keyorix@example.com"); err != nil {
		return nil, err
	}
	if err := m.To(rcpt); err != nil {
		return nil, err
	}
	m.Subject(subject)
	m.SetBodyString(gomail.TypeTextPlain, body)
	return m, nil
}

type goMailBuilder func(rcpt, subject, body string) (*gomail.Msg, error)

// The known library quirks this oracle accepts (encoded-word lookalikes, the net/mail
// backslash display name, go-mail folding, the quoted-printable stale CR) are the shared
// table internal/fuzzutil/quirks; add or retire one there, not here.

func checkGoMailRender(t *testing.T, rcpt, subject, body string, build goMailBuilder) {
	t.Helper()
	baseline := renderGoMail(t, build, "a@example.com", "s", "b")
	if baseline == nil {
		t.Fatal("harness: benign message failed to build")
	}
	wantRcpt, rcptErr := mail.ParseAddress(rcpt)
	m, err := build(rcpt, subject, body)
	if err != nil {
		if rcptErr == nil {
			t.Fatalf("O2 ADDRESS: go-mail rejected %q (%v) though net/mail parses it", rcpt, err)
		}
		return // rejected recipient: nothing is rendered or sent
	}
	if rcptErr != nil {
		t.Fatalf("O2 ADDRESS: go-mail accepted %q though net/mail rejects it (%v)", rcpt, rcptErr)
	}
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		t.Fatalf("harness: WriteTo failed: %v", err)
	}
	raw := buf.Bytes()

	// O5 framing.
	for i, c := range raw {
		switch {
		case c == 0:
			t.Fatalf("O5 FRAMING: NUL at byte %d\n rcpt=%q subject=%q body=%q", i, rcpt, subject, body)
		case c == '\n' && (i == 0 || raw[i-1] != '\r'):
			t.Fatalf("O5 FRAMING: bare LF at byte %d\n rcpt=%q subject=%q body=%q\n msg=%q", i, rcpt, subject, body, raw)
		case c == '\r' && (i+1 == len(raw) || raw[i+1] != '\n'):
			t.Fatalf("O5 FRAMING: bare CR at byte %d\n rcpt=%q subject=%q body=%q\n msg=%q", i, rcpt, subject, body, raw)
		}
	}
	inHeader := true
	for line := range bytes.SplitSeq(raw, []byte("\r\n")) {
		if len(line) == 0 {
			inHeader = false
		}
		if len(line) > 998 && !(inHeader && quirks.UnbreakableHeaderLine(line)) {
			t.Fatalf("O5 FRAMING: %d-octet line (limit 998)\n rcpt=%q subject=%q body=%q\n line=%.120q...", len(line), rcpt, subject, body, line)
		}
	}

	// O1 header set.
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("O1 HEADER SET: rendered message does not parse: %v\n msg=%q", err, raw)
	}
	if got, want := headerShape(msg.Header), headerShape(baseline.Header); !maps.Equal(got, want) {
		t.Fatalf("O1 HEADER SET: header fields %v, a benign message has %v\n rcpt=%q subject=%q body=%q\n msg=%q", got, want, rcpt, subject, body, raw)
	}

	// O2 address.
	tos, err := msg.Header.AddressList("To")
	if err != nil && quirks.StdlibCannotRoundTripAddress(wantRcpt, msg.Header.Get("To")) {
		// STDLIB-ADDRESS-BACKSLASH (golang/go#80592): net/mail.Address.String Q-encodes a
		// display name holding a backslash with the backslash left raw, which AddressList
		// then rejects. The header is exactly what the standard library itself formats, so
		// this is its defect, not go-mail's. Only this exact shape is waived; O1 still pins
		// the header set.
		tos, err = []*mail.Address{wantRcpt}, nil
	}
	if err == nil && len(tos) == 1 && tos[0].Address != wantRcpt.Address &&
		quirks.StdlibCollapsesFoldedAddress(wantRcpt, tos[0], raw) {
		// TEXTPROTO-FOLDED-ADDRESS-COLLAPSE (go-mail#670, KFZ-2026-194): go-mail folds a
		// quoted local part holding runs of spaces and net/textproto joins the fold with one
		// space. The header is RFC-correct (unfolded the RFC way it parses to exactly the
		// recipient, which the predicate checks); the reader loses whitespace. Only the
		// addr-spec is waived: the display name stays as parsed, so the O2 name check
		// below still judges it, and the envelope check pins the addr-spec.
		tos = []*mail.Address{{Name: tos[0].Name, Address: wantRcpt.Address}}
	}
	// The display name is compared up to folding whitespace, like the Subject in O3
	// (GOMAIL-FOLD-WHITESPACE-RUN): go-mail folds a long header at a space and a run of spaces at
	// the fold point comes back one shorter (a long display name with three spaces in a row reads
	// back with two). Cosmetic, not structure; the addr-spec and the header set stay exact.
	if err != nil || len(tos) != 1 || tos[0].Address != wantRcpt.Address || quirks.NormFolding(tos[0].Name) != quirks.NormFolding(wantRcpt.Name) {
		t.Fatalf("O2 ADDRESS: To header %q parses to %v (err %v), want exactly %#v", msg.Header.Get("To"), tos, err, *wantRcpt)
	}
	rcpts, err := m.GetRecipients()
	if err != nil || len(rcpts) != 1 {
		t.Fatalf("O2 ADDRESS: GetRecipients = %q, %v", rcpts, err)
	}
	if strings.ContainsAny(rcpts[0], "\r\n\x00") {
		t.Fatalf("O2 ADDRESS: envelope recipient %q carries CR/LF/NUL", rcpts[0])
	}
	if env, err := mail.ParseAddress(rcpts[0]); err != nil || env.Address != wantRcpt.Address || env.Name != "" {
		t.Fatalf("O2 ADDRESS: envelope recipient %q parses to %v (err %v), want addr-spec %q", rcpts[0], env, err, wantRcpt.Address)
	}

	// O3 subject.
	// A plain subject that itself contains an encoded-word shape is the named exception
	// (ENCODED-WORD-LOOKALIKE): it reaches the reader verbatim, which may decode it or, for
	// an unknown charset, fail to. Neither is an injection, so O3 does not judge it.
	if !quirks.EncodedWordLookalike(subject) {
		gotSubj, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
		if err != nil {
			t.Fatalf("O3 SUBJECT: Subject header %q does not decode: %v", msg.Header.Get("Subject"), err)
		}
		if quirks.NormFolding(gotSubj) != quirks.NormFolding(subject) {
			t.Fatalf("O3 SUBJECT: subject %q renders as %q and decodes to %q", subject, msg.Header.Get("Subject"), gotSubj)
		}
	}

	// O4 body.
	if cte := msg.Header.Get("Content-Transfer-Encoding"); cte != "quoted-printable" {
		t.Fatalf("harness: unexpected Content-Transfer-Encoding %q", cte)
	}
	gotBody, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil {
		t.Fatalf("O4 BODY: quoted-printable body does not decode: %v\n msg=%q", err, raw)
	}
	if want := crlfLineBreaks(body); string(gotBody) != want && string(gotBody) != quirks.QPStaleCRLineBreaks(body) {
		t.Fatalf("O4 BODY: body %q decodes back as %q, want %q", body, gotBody, want)
	}
}

func renderGoMail(t *testing.T, build goMailBuilder, rcpt, subject, body string) *mail.Message {
	t.Helper()
	m, err := build(rcpt, subject, body)
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		return nil
	}
	msg, err := mail.ReadMessage(&buf)
	if err != nil {
		return nil
	}
	return msg
}

// headerShape counts each header field name.
func headerShape(h mail.Header) map[string]int {
	out := map[string]int{}
	for k, v := range h {
		out[k] = len(v)
	}
	return out
}

// crlfLineBreaks rewrites every line break (CRLF, lone LF, lone CR) as CRLF, which is
// how a text/plain body is carried.
func crlfLineBreaks(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}
