package quirks

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"

	"github.com/golang-jwt/jwt/v5"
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
	"ENCODED-WORD-LOOKALIKE":                  stillEncodedWordLookalike,
	"STDLIB-ADDRESS-BACKSLASH":                stillStdlibAddressBackslash,
	"GOMAIL-FOLD-AT-SPACES-ONLY":              stillGomailFoldAtSpacesOnly,
	"TEXTPROTO-FOLDED-ADDRESS-COLLAPSE":       stillTextprotoFoldedAddressCollapse,
	"GOMAIL-FOLD-WHITESPACE-RUN":              stillGomailFoldWhitespaceRun,
	"STDLIB-QP-STALE-CR":                      stillStdlibQPStaleCR,
	"JWT-BASE64URL-SPARE-BITS":                stillJWTSpareBits,
	"STDLIB-URL-LEADING-DOUBLE-SLASH-REPARSE": stillStdlibURLReparseDrift,
}

// expiredMessage is what a red TestQuirkStillTrue says. It names the action
// ("delete this exemption") because the person reading a red run is usually not
// the one who wrote the entry.
func expiredMessage(e Entry, why string) string {
	return fmt.Sprintf("quirk %s (%s) no longer reproduces: %s.\nDelete this exemption: remove the entry from quirks.All, its predicate %v, its stillTrue check and every use of the predicate in the fuzz oracles (rg 'quirks\\.'), then run the oracles over their corpus. Do not edit the check until it passes",
		e.ID, e.Library, why, e.Uses)
}

func TestQuirkStillTrue(t *testing.T) {
	for _, e := range All {
		t.Run(e.ID, func(t *testing.T) {
			check, ok := stillTrue[e.ID]
			if !ok {
				t.Fatalf("entry %s has no still-true check: an exemption must carry its expiry test", e.ID)
			}
			if why := check(t); why != "" {
				t.Fatal(expiredMessage(e, why))
			}
		})
	}
}

// predicateTestNames names, per entry, the top-level tests that prove its
// predicates: one with the shape the record describes (matched) and one with near
// misses (not matched). They may be the same function. TestTableIsComplete checks
// that each exists in this package and mentions every predicate the entry uses.
type predicateTestNames struct{ Positive, Negative string }

var predicateTests = map[string]predicateTestNames{
	"ENCODED-WORD-LOOKALIKE":                  {"TestEncodedWordLookalike_FixturesRedOldGreenNew", "TestEncodedWordLookalike_Negatives"},
	"STDLIB-ADDRESS-BACKSLASH":                {"TestStdlibCannotRoundTripAddress_Fixtures", "TestStdlibCannotRoundTripAddress_Fixtures"},
	"GOMAIL-FOLD-AT-SPACES-ONLY":              {"TestUnbreakableHeaderLine_SpaceIsTheOnlyFoldPoint", "TestUnbreakableHeaderLine_SpaceIsTheOnlyFoldPoint"},
	"TEXTPROTO-FOLDED-ADDRESS-COLLAPSE":       {"TestStdlibCollapsesFoldedAddress", "TestStdlibCollapsesFoldedAddress"},
	"GOMAIL-FOLD-WHITESPACE-RUN":              {"TestNormFolding_Fixtures", "TestNormFolding_Fixtures"},
	"STDLIB-QP-STALE-CR":                      {"TestQPStaleCRLineBreaks_Fixtures", "TestQPStaleCRLineBreaks_Fixtures"},
	"JWT-BASE64URL-SPARE-BITS":                {"TestJWTSignatureSpareBitsRespelling_Positive", "TestJWTSignatureSpareBitsRespelling_Negatives"},
	"STDLIB-URL-LEADING-DOUBLE-SLASH-REPARSE": {"TestStdlibURLReparseDrift_Positive", "TestStdlibURLReparseDrift_Negatives"},
}

// tableEnv is everything checkEntry measures an entry against. It is a value so
// that TestCheckEntryRejectsIncompleteEntries can hand it a deliberately
// incomplete entry and see the check go red.
type tableEnv struct {
	predicateDocs map[string]string // predicate name -> doc comment
	stillTrue     map[string]bool   // entry IDs with an expiry check
	predTests     map[string]predicateTestNames
	testBodies    map[string]map[string]bool // top-level Test name -> identifiers its body mentions
}

var (
	rfcCitation = regexp.MustCompile(`^RFC [0-9]+ section [0-9]`)
	idPattern   = regexp.MustCompile(`^[A-Z0-9]+(-[A-Z0-9]+)+$`)
)

// checkEntry returns one message per way e is incomplete. An entry needs: an ID,
// a library, a version range and a description; a citation (an RFC section or an
// upstream GitHub URL that was checked, or exactly TODO-CITATION); its registry
// record; a still-true check; predicates that exist and name the entry; and a
// positive and a negative predicate test that exist and exercise every
// predicate. An entry without them fails the build.
func checkEntry(e Entry, env tableEnv) []string {
	var bad []string
	add := func(format string, args ...any) { bad = append(bad, e.ID+": "+fmt.Sprintf(format, args...)) }
	if !idPattern.MatchString(e.ID) {
		add("ID is empty or not UPPER-KEBAB")
	}
	if e.Library == "" || e.Versions == "" || e.Description == "" {
		add("library, versions and description are all required")
	}
	switch {
	case e.Citation == "":
		add("no Citation: give the RFC section or upstream issue, or write TODO-CITATION")
	case e.Citation == "TODO-CITATION", rfcCitation.MatchString(e.Citation), strings.HasPrefix(e.Citation, "https://github.com/"):
	default:
		add("Citation %q is none of: an \"RFC n section m\" reference, a GitHub URL, TODO-CITATION", e.Citation)
	}
	for _, r := range e.Refs {
		if !strings.HasPrefix(r, "https://github.com/") {
			add("reference %q is not a GitHub URL", r)
		}
	}
	if len(e.KFZ) == 0 {
		add("names no registry record (KFZ)")
	}
	for _, k := range e.KFZ {
		if !strings.HasPrefix(k, "KFZ-2026-") {
			add("registry record %q is not a KFZ id", k)
		}
	}
	if !env.stillTrue[e.ID] {
		add("no still-true (still-reproduces) check in stillTrue")
	}
	if len(e.Uses) == 0 {
		add("names no predicate")
	}
	for _, u := range e.Uses {
		doc, ok := env.predicateDocs[u]
		if !ok {
			add("predicate %s is not a function documented in predicates.go", u)
		} else if !strings.Contains(doc, "Entry "+e.ID) {
			add("doc comment of %s does not say \"Entry %s\"", u, e.ID)
		}
	}
	pt, ok := env.predTests[e.ID]
	if !ok {
		add("no predicate tests registered (positive and negative)")
		return bad
	}
	for kind, name := range map[string]string{"positive": pt.Positive, "negative": pt.Negative} {
		idents, ok := env.testBodies[name]
		if !ok {
			add("%s predicate test %q does not exist as a top-level Test function", kind, name)
			continue
		}
		for _, u := range e.Uses {
			if !idents[u] {
				add("%s predicate test %s never mentions predicate %s", kind, name, u)
			}
		}
	}
	return bad
}

func loadTableEnv(t *testing.T) tableEnv {
	t.Helper()
	env := tableEnv{
		predicateDocs: map[string]string{},
		stillTrue:     map[string]bool{},
		predTests:     predicateTests,
		testBodies:    map[string]map[string]bool{},
	}
	for id, fn := range stillTrue {
		env.stillTrue[id] = fn != nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "predicates.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Doc != nil {
			env.predicateDocs[fd.Name.Name] = strings.Join(strings.Fields(fd.Doc.Text()), " ")
		}
	}
	tests, err := filepath.Glob("*_test.go")
	if err != nil || len(tests) == 0 {
		t.Fatalf("harness: no test files found: %v", err)
	}
	for _, path := range tests {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Body == nil || !strings.HasPrefix(fd.Name.Name, "Test") {
				continue
			}
			idents := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					idents[id.Name] = true
				}
				return true
			})
			env.testBodies[fd.Name.Name] = idents
		}
	}
	return env
}

// TestTableIsComplete is the rule for adding an entry, machine-checked (see
// checkEntry). It also fails on a stillTrue or predicateTests row for an ID that
// is not in All, and logs the entries still waiting for a citation.
func TestTableIsComplete(t *testing.T) {
	env := loadTableEnv(t)
	seen := map[string]bool{}
	for _, e := range All {
		if seen[e.ID] {
			t.Fatalf("entry ID %q is duplicated", e.ID)
		}
		seen[e.ID] = true
		for _, msg := range checkEntry(e, env) {
			t.Error(msg)
		}
		if e.Citation == "TODO-CITATION" {
			t.Logf("%s: TODO-CITATION (no checked upstream reference yet)", e.ID)
		}
	}
	for id := range stillTrue {
		if !seen[id] {
			t.Errorf("stillTrue has a check for %s, which is not in All", id)
		}
	}
	for id := range predicateTests {
		if !seen[id] {
			t.Errorf("predicateTests has a row for %s, which is not in All", id)
		}
	}
}

// TestCheckEntryRejectsIncompleteEntries is the red proof for TestTableIsComplete:
// a complete entry passes checkEntry and each deliberate omission is reported.
// A guard nobody has watched fail is not a guard.
func TestCheckEntryRejectsIncompleteEntries(t *testing.T) {
	env := tableEnv{
		predicateDocs: map[string]string{"Pred": "Pred does a thing. Entry GOOD-ONE."},
		stillTrue:     map[string]bool{"GOOD-ONE": true},
		predTests:     map[string]predicateTestNames{"GOOD-ONE": {"TestPos", "TestNeg"}},
		testBodies:    map[string]map[string]bool{"TestPos": {"Pred": true}, "TestNeg": {"Pred": true}},
	}
	good := Entry{ID: "GOOD-ONE", Citation: "TODO-CITATION", Library: "l", Versions: "v", Description: "d",
		KFZ: []string{"KFZ-2026-1"}, Uses: []string{"Pred"}}
	if bad := checkEntry(good, env); len(bad) != 0 {
		t.Fatalf("control: a complete entry was rejected: %v", bad)
	}
	for name, tc := range map[string]struct {
		mutate func(e *Entry, env *tableEnv)
		want   string
	}{
		"no citation":              {func(e *Entry, _ *tableEnv) { e.Citation = "" }, "no Citation"},
		"free-text citation":       {func(e *Entry, _ *tableEnv) { e.Citation = "see the issue" }, "Citation"},
		"no still-true check":      {func(_ *Entry, env *tableEnv) { env.stillTrue = map[string]bool{} }, "still-true"},
		"no predicate tests":       {func(_ *Entry, env *tableEnv) { env.predTests = map[string]predicateTestNames{} }, "no predicate tests"},
		"positive test is missing": {func(_ *Entry, env *tableEnv) { delete(env.testBodies, "TestPos") }, "positive predicate test"},
		"negative test is missing": {func(_ *Entry, env *tableEnv) { delete(env.testBodies, "TestNeg") }, "negative predicate test"},
		"test ignores predicate": {func(_ *Entry, env *tableEnv) {
			env.testBodies = map[string]map[string]bool{"TestPos": {"Pred": true}, "TestNeg": {}}
		}, "never mentions predicate"},
		"predicate not documented": {func(_ *Entry, env *tableEnv) { env.predicateDocs = map[string]string{} }, "not a function documented"},
		"doc does not name entry":  {func(_ *Entry, env *tableEnv) { env.predicateDocs["Pred"] = "Pred does a thing." }, "does not say"},
		"no registry record":       {func(e *Entry, _ *tableEnv) { e.KFZ = nil }, "registry record"},
	} {
		e := good
		env2 := env
		env2.predicateDocs = maps.Clone(env.predicateDocs)
		env2.testBodies = maps.Clone(env.testBodies)
		tc.mutate(&e, &env2)
		bad := checkEntry(e, env2)
		if len(bad) == 0 || !strings.Contains(strings.Join(bad, "\n"), tc.want) {
			t.Errorf("%s: checkEntry = %v, want a message containing %q", name, bad, tc.want)
		}
	}
}

// TestExpiredMessageSaysDeleteThisExemption pins the wording a red
// TestQuirkStillTrue shows, so the instruction cannot drift away.
func TestExpiredMessageSaysDeleteThisExemption(t *testing.T) {
	msg := expiredMessage(Entry{ID: "X-Y", Library: "lib", Uses: []string{"P"}}, "the library changed")
	for _, want := range []string{"X-Y", "no longer reproduces", "Delete this exemption", "the library changed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("expired message %q lacks %q", msg, want)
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

// jwtSpareBitsReason mints an ES256 token (a 64-byte signature is 86 base64url
// characters, so the last character carries 4 spare bits), respells the last
// character's lowest spare bit and asks golang-jwt to verify the respelled token.
// It returns a reason when that no longer reproduces the quirk. strict selects the
// parser's WithStrictDecoding option, which is the library's own fix: a strict
// parser must refuse the respelling, which is how the red proof below shows this
// check can go red.
func jwtSpareBitsReason(t *testing.T, strict bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{Subject: "s"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, signed[len(signed)-1])
	if last < 0 {
		t.Fatalf("harness: signature ends in a non-base64url byte")
	}
	respelled := signed[:len(signed)-1] + string(alphabet[last^1])
	opts := []jwt.ParserOption{jwt.WithValidMethods([]string{"ES256"})}
	if strict {
		opts = append(opts, jwt.WithStrictDecoding())
	}
	verify := func(tok string) error {
		_, err := jwt.NewParser(opts...).Parse(tok, func(*jwt.Token) (any, error) { return &key.PublicKey, nil })
		return err
	}
	if err := verify(signed); err != nil {
		t.Fatalf("harness: the genuine token does not verify: %v", err)
	}
	if err := verify(respelled); err != nil {
		return "golang-jwt now refuses a signature spelled with different spare trailing bits: " + err.Error()
	}
	if !JWTSignatureSpareBitsRespelling(respelled, signed) {
		return "the predicate no longer recognises the respelling the library accepts"
	}
	return ""
}

func stillJWTSpareBits(t *testing.T) string { return jwtSpareBitsReason(t, false) }

// TestStillJWTSpareBitsGoesRedWhenLibraryIsStrict: the expiry check is red when
// the library behaves as the fix would make it (strict decoding).
func TestStillJWTSpareBitsGoesRedWhenLibraryIsStrict(t *testing.T) {
	if why := jwtSpareBitsReason(t, true); !strings.Contains(why, "no longer refuses") && !strings.Contains(why, "now refuses") {
		t.Fatalf("a strict parser must expire the quirk, got reason %q", why)
	}
}

// stillStdlibURLReparseDrift drives net/url itself with a reference built from
// parts: a slash pair, an escaped slash, then a raw space (an invalid encoding in
// the raw path).
func stillStdlibURLReparseDrift(t *testing.T) string {
	s := "/" + "%2F" + " 0"
	u, err := url.Parse(s)
	if err != nil {
		return "net/url now rejects the reference"
	}
	if u2, err := url.Parse(u.String()); err == nil && u2.Host == u.Host && u2.Path == u.Path {
		return "net/url now keeps the path through String and Parse"
	}
	if !StdlibURLReparseDrift(s) {
		return "the predicate no longer recognises the drift net/url shows"
	}
	return ""
}
