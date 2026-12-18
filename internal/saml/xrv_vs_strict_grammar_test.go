package saml

// xrv_vs_strict_grammar_test.go: differential of mattermost/xml-roundtrip-validator
// (xrv.Validate) against a small strict XML document-grammar checker that lives only in
// this test file, with encoding/xml's own full token walk as the third verdict.
// See docs/fuzzing/xrv-vs-strict-grammar.md.
//
// What these oracles do NOT verify: that the strict checker is a complete XML 1.0
// validator (no DTD, no entity, no namespace-binding, no encoding transcoding), that any
// disagreement is reachable from a live Keyorix caller, or anything about real IdP
// traffic. The strict checker is a yardstick for a document-grammar gap, not a spec.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"encoding/base64"
	"encoding/xml"

	xrv "github.com/mattermost/xml-roundtrip-validator"

	"github.com/keyorixhq/keyorix/internal/saml/samltest"
)

// Reasons the strict checker rejects with (stable short strings, used to bucket).
const (
	rsnEmpty         = "empty-or-no-root"
	rsnSyntax        = "stdlib-syntax-or-encoding"
	rsnDoctype       = "directive-or-doctype"
	rsnTextBefore    = "text-before-root"
	rsnTextAfter     = "text-after-root"
	rsnSecondRoot    = "second-root-element"
	rsnXMLDeclPos    = "xml-declaration-not-at-start"
	rsnPITarget      = "processing-instruction-target-xml"
	rsnCommentDashes = "comment-contains-double-dash"
	rsnBadName       = "malformed-name"
	rsnDupAttr       = "duplicate-attribute"
	rsnUnbalanced    = "unbalanced-tokens"
)

type strictErr struct{ reason, detail string }

func (e *strictErr) Error() string { return e.reason + ": " + e.detail }

func isXMLSpace(b []byte) bool {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return false
		}
	}
	return true
}

// validQName checks Name (NCName[:NCName]) using the stdlib's own name tables via a
// round trip: a name is acceptable when a start tag carrying it re-tokenizes to itself.
func validQName(prefix, local string) bool {
	if local == "" || strings.Contains(local, ":") || strings.Contains(prefix, ":") {
		return false
	}
	n := local
	if prefix != "" {
		n = prefix + ":" + local
	}
	if strings.ContainsAny(n, " \t\r\n<>/=\"'&") {
		return false
	}
	d := xml.NewDecoder(strings.NewReader("<" + n + "/>"))
	tok, err := d.RawToken()
	if err != nil {
		return false
	}
	se, ok := tok.(xml.StartElement)
	return ok && se.Name.Local == local && se.Name.Space == prefix
}

// strictGrammarCheck reports nil when data matches: [BOM-free] prolog (optional XML
// declaration at byte 0, then whitespace/comments/PIs), exactly one balanced root element,
// then only whitespace/comments/PIs until EOF. No DOCTYPE or any other directive, no
// "--" in comments, no duplicate attributes, well-formed names.
func strictGrammarCheck(data []byte) error {
	if !utf8.Valid(data) {
		return &strictErr{rsnSyntax, "invalid UTF-8"}
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	var stack []string
	roots := 0
	for {
		off := dec.InputOffset()
		tok, err := dec.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return &strictErr{rsnSyntax, err.Error()}
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) == 0 {
				if roots > 0 {
					return &strictErr{rsnSecondRoot, t.Name.Local}
				}
				roots++
			}
			if !validQName(t.Name.Space, t.Name.Local) {
				return &strictErr{rsnBadName, t.Name.Space + ":" + t.Name.Local}
			}
			seen := map[string]bool{}
			for _, a := range t.Attr {
				if !validQName(a.Name.Space, a.Name.Local) {
					return &strictErr{rsnBadName, "attr " + a.Name.Space + ":" + a.Name.Local}
				}
				k := a.Name.Space + ":" + a.Name.Local
				if seen[k] {
					return &strictErr{rsnDupAttr, k}
				}
				seen[k] = true
			}
			stack = append(stack, qn(t.Name))
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != qn(t.Name) {
				return &strictErr{rsnUnbalanced, "end " + qn(t.Name)}
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 && !isXMLSpace(t) {
				if roots == 0 {
					return &strictErr{rsnTextBefore, fmt.Sprintf("%q", truncate(string(t), 20))}
				}
				return &strictErr{rsnTextAfter, fmt.Sprintf("%q", truncate(string(t), 20))}
			}
		case xml.Comment:
			if bytes.Contains(t, []byte("--")) || bytes.HasSuffix(t, []byte("-")) {
				return &strictErr{rsnCommentDashes, ""}
			}
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml") {
				if off != 0 {
					return &strictErr{rsnXMLDeclPos, ""}
				}
			} else if !validQName("", t.Target) {
				return &strictErr{rsnBadName, "PI target"}
			}
		case xml.Directive:
			return &strictErr{rsnDoctype, truncate(string(t), 20)}
		}
	}
	if len(stack) != 0 {
		return &strictErr{rsnUnbalanced, "unclosed " + stack[len(stack)-1]}
	}
	if roots == 0 {
		return &strictErr{rsnEmpty, ""}
	}
	return nil
}

func qn(n xml.Name) string {
	if n.Space != "" {
		return n.Space + ":" + n.Local
	}
	return n.Local
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// stdlibFullDecode walks every token with the namespace-translating, end-matching
// Token() until EOF: encoding/xml's own full decode verdict (it never checks that a
// document has exactly one root or that text is absent after it).
func stdlibFullDecode(data []byte) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		_, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func xrvVerdict(data []byte) error { return xrv.Validate(bytes.NewReader(data)) }

type verdict struct{ xrv, strict, std error }

func judge(data []byte) verdict {
	return verdict{xrvVerdict(data), strictGrammarCheck(data), stdlibFullDecode(data)}
}

func strictReason(err error) string {
	var se *strictErr
	if errors.As(err, &se) {
		return se.reason
	}
	return ""
}

// class: "a" xrv accepts / strict rejects; "b" xrv rejects / strict accepts; "c" agree.
func (v verdict) class() string {
	switch {
	case v.xrv == nil && v.strict != nil:
		return "a"
	case v.xrv != nil && v.strict == nil:
		return "b"
	}
	return "c"
}

// key buckets a disagreement by a stable reason: strict's reason for (a), xrv's error
// type for (b).
func (v verdict) key() string {
	switch v.class() {
	case "a":
		return "a/" + strictReason(v.strict)
	case "b":
		return "b/" + xrvReason(v.xrv)
	}
	return "c"
}

func xrvReason(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if i := strings.Index(s, ":"); i > 0 && i < 40 {
		s = s[:i]
	}
	return fmt.Sprintf("%T/%s", err, s)
}

type tally struct {
	mu        sync.Mutex
	counts    map[string]int
	example   map[string][]byte
	stdBreak  int // strict accepted, stdlib rejected (checker bug => must stay 0)
	xrvNotStd int // xrv accepted, stdlib full decode rejected
}

func newTally() *tally { return &tally{counts: map[string]int{}, example: map[string][]byte{}} }

func (ty *tally) add(data []byte, v verdict) {
	ty.mu.Lock()
	defer ty.mu.Unlock()
	if v.strict == nil && v.std != nil {
		ty.stdBreak++
	}
	if v.xrv == nil && v.std != nil {
		ty.xrvNotStd++
	}
	k := v.key()
	ty.counts[k]++
	if k == "c" {
		return
	}
	if old, ok := ty.example[k]; !ok || len(data) < len(old) {
		ty.example[k] = append([]byte(nil), data...)
	}
}

// minimize greedily deletes chunks while the disagreement key stays the same.
func minimize(data []byte, key string) []byte {
	cur := append([]byte(nil), data...)
	for chunk := len(cur) / 2; chunk >= 1; chunk /= 2 {
		for i := 0; i+chunk <= len(cur); {
			cand := append(append([]byte(nil), cur[:i]...), cur[i+chunk:]...)
			if judge(cand).key() == key {
				cur = cand
			} else {
				i += chunk
			}
		}
	}
	return cur
}

func (ty *tally) report(t *testing.T) {
	t.Helper()
	ty.mu.Lock()
	defer ty.mu.Unlock()
	keys := make([]string, 0, len(ty.counts))
	for k := range ty.counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "c" {
			t.Logf("class c (agree): %d", ty.counts[k])
			continue
		}
		m := minimize(ty.example[k], k)
		t.Logf("%s: %d  minimized example: %q", k, ty.counts[k], truncate(string(m), 160))
	}
	t.Logf("xrv accepts but encoding/xml full decode rejects: %d; strict accepts but stdlib rejects (must be 0): %d",
		ty.xrvNotStd, ty.stdBreak)
}

// xrvStrictSeeds returns the fixture seeds: a validly signed response, the same with the
// epilogue / prefix-rebind / DOCTYPE shapes, metadata documents, and small hand cases.
func xrvStrictSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	fx, err := samltest.NewIdPFixture(diffIDPEntityID)
	if err != nil {
		tb.Fatalf("NewIdPFixture: %v", err)
	}
	p, err := NewProvider(Config{
		Name: "corp", IDPMetadataXML: fx.MetadataXML, SPEntityID: diffSPEntityID, ACSURL: diffACSURL,
		AllowIDPInitiated: true, EmailAttr: "mail", NameAttr: "cn", GroupsAttr: "eduPersonAffiliation",
	})
	if err != nil {
		tb.Fatalf("NewProvider: %v", err)
	}
	spMeta := p.RawServiceProviderMetadata()
	b64, err := samltest.SignedResponse(fx, diffIDPEntityID, spMeta, diffSubject, diffSubject, "User Corp", []string{"admins"}, "return-here")
	if err != nil {
		tb.Fatalf("SignedResponse: %v", err)
	}
	resp, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		tb.Fatalf("decode: %v", err)
	}
	spXML, err := xml.Marshal(spMeta)
	if err != nil {
		tb.Fatalf("marshal SP metadata: %v", err)
	}
	seeds := [][]byte{
		resp,
		append(append([]byte(nil), resp...), "trailing text"...),
		append(append([]byte(nil), resp...), "<!-- trailing -->"...),
		append(append([]byte(nil), resp...), "<?pi x?>"...),
		append(append([]byte(nil), resp...), "\n"...),
		append([]byte("<?xml version=\"1.0\"?>\n"), resp...),
		append([]byte("junk"), resp...),
		bytes.Replace(resp, []byte("<saml:NameID"), []byte("<saml:NameID xmlns:saml=\"urn:other\""), 1),
		bytes.Replace(resp, []byte("xmlns:saml="), []byte("xmlns:samlp="), 1),
		append([]byte("<!DOCTYPE a [<!ENTITY e \"x\">]>"), resp...),
		fx.MetadataXML,
		spXML,
		[]byte(`<a/>`), []byte(`<a><![CDATA[]]></a>`), []byte(`<a><b x="1" x="2"/></a>`), []byte(`<a/><b/>`), []byte(`<a/>x`),
		[]byte("<a>t</a><!-- c --><?p?>\n"), []byte(`<a><!-- a--b --></a>`), []byte(`<a:b xmlns:a="u"/>`),
	}
	return seeds
}

// mutate applies a few random byte-level edits (flip/insert/delete/dup/splice from a
// token pool) deterministically from rng.
func mutate(rng *rand.Rand, in []byte) []byte {
	pool := []string{"<", ">", "</", "<!--", "-->", "<?", "?>", "<![CDATA[", "]]>", "<!DOCTYPE x>", "&", "&amp;", "\"", "'", " ", "\n", "x", ":", "\x00", "\xff", "<a>", "</a>", "<a/>", "xmlns:a=\"u\""}
	out := append([]byte(nil), in...)
	for n := 1 + rng.Intn(3); n > 0; n-- {
		if len(out) == 0 {
			out = append(out, pool[rng.Intn(len(pool))]...)
			continue
		}
		i := rng.Intn(len(out))
		switch rng.Intn(5) {
		case 0:
			out[i] ^= byte(1 << rng.Intn(8))
		case 1:
			out = append(out[:i], append([]byte(pool[rng.Intn(len(pool))]), out[i:]...)...)
		case 2:
			j := min(len(out), i+1+rng.Intn(8))
			out = append(out[:i], out[j:]...)
		case 3:
			out = append(out, pool[rng.Intn(len(pool))]...)
		case 4:
			out = append([]byte(pool[rng.Intn(len(pool))]), out...)
		}
	}
	return out
}

var xrvStrictTally = newTally()

// FuzzXRVvsStrictGrammar compares xrv.Validate, the strict grammar checker and the
// encoding/xml full decode on every input. Disagreements are tallied (not failures); the
// only hard assertion is checker self-consistency: strict accepting what encoding/xml
// itself rejects would be a bug in the checker. Counts printed per worker process are not
// aggregated across workers; use TestXRVvsStrictGrammar_CorpusCounts for counts.
func FuzzXRVvsStrictGrammar(f *testing.F) {
	for _, s := range xrvStrictSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v := judge(data)
		xrvStrictTally.add(data, v)
		if v.strict == nil && v.std != nil {
			t.Fatalf("strict checker accepted input that encoding/xml rejects (%v): %q", v.std, truncate(string(data), 200))
		}
	})
}

// TestXRVvsStrictGrammar_CorpusCounts runs the seeds plus 20000 deterministic
// (seeded) mutations of them through the three verdicts and logs the disagreement counts
// and one minimized example per distinct reason. Also asserts the strict checker catches
// every seed xrv catches, and that class (a) is non-empty (the known epilogue gap).
func TestXRVvsStrictGrammar_CorpusCounts(t *testing.T) {
	seeds := xrvStrictSeeds(t)
	ty := newTally()
	rng := rand.New(rand.NewSource(1))
	run := func(b []byte) {
		v := judge(b)
		ty.add(b, v)
		if v.strict == nil && v.std != nil {
			t.Fatalf("checker bug: strict accepts, stdlib rejects (%v): %q", v.std, truncate(string(b), 200))
		}
	}
	for _, s := range seeds {
		run(s)
		// seed-level: strict must reject everything xrv rejects
		if v := judge(s); v.class() == "b" && !bytes.Contains(s, []byte("<![CDATA[]]>")) { // empty CDATA: known xrv false positive
			t.Errorf("seed accepted by strict but rejected by xrv (xrv stricter): %q", truncate(string(s), 120))
		}
	}
	for i := 0; i < 20000; i++ {
		run(mutate(rng, seeds[rng.Intn(len(seeds))]))
	}
	ty.report(t)
	if ty.counts["a/"+rsnTextAfter] == 0 {
		t.Fatal("expected the known trailing-text gap (class a) to be observed")
	}
}
