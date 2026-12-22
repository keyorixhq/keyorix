package repro2http

import (
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// plantedSecrets are the registered live values the fixture reproducers carry.
// Every output must be free of them in every form.
var plantedSecrets = map[string]Class{
	"PLANTED-secret-value-7c1e9a": ClassKey,
	"PLANTED-pw-Zx81qq":           ClassPassword,
	"PLANTED-token-9f3a7c21d4e5":  ClassToken,
	"PLANTED-token-qq77aa11bb22":  ClassToken,
	"PLANTED/key+one":             ClassKey,
	"planted-base64-secret-001":   ClassKey,
}

// plantedUnregistered are values the sanitiser must catch by shape alone.
var plantedUnregistered = []string{
	"planted.user@corp-planted.example",
	"kx-planted-host.internal.example",
}

var plantedHosts = []string{"kx-planted-host.internal.example"}

func fixture(t *testing.T, name string) Request {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("fixtures", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseEntry("fixtures/"+name+".txt", data)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := e.Bytes(0)
	tg, _ := e.Bytes(1)
	body, _ := e.Bytes(2)
	auth, _ := e.Bytes(3)
	h := http.Header{}
	if len(auth) > 0 {
		h.Set("Authorization", string(auth))
	}
	h.Set("Content-Type", "application/json")
	h.Set("Host", "kx-planted-host.internal.example")
	return Request{
		Source: Source{Target: "FuzzPlanted", Path: e.Path, SHA256: e.SHA256},
		Method: string(m), Target: string(tg), Header: h, Body: body, ExpectClass: 4,
	}
}

func sanitiser() *Sanitiser {
	return &Sanitiser{Secrets: plantedSecrets, Hosts: plantedHosts}
}

func TestParseEntry(t *testing.T) {
	e, err := ParseEntry("x", []byte("go test fuzz v1\nuint64(18446744073709551615)\nbyte('\\x13')\nint(-5)\nstring(\"a\\x00b\")\n[]byte(\"\\xfe\")\nuint16(0x10)\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Values) != 6 {
		t.Fatalf("values %d", len(e.Values))
	}
	if n, _ := e.Uint(0); n != 1<<64-1 {
		t.Errorf("uint64: %d", n)
	}
	if n, _ := e.Uint(1); n != 0x13 {
		t.Errorf("byte: %d", n)
	}
	if n, _ := e.Uint(2); int64(n) != -5 {
		t.Errorf("int: %d", int64(n))
	}
	if b, _ := e.Bytes(3); string(b) != "a\x00b" {
		t.Errorf("string: %q", b)
	}
	if b, _ := e.Bytes(4); len(b) != 1 || b[0] != 0xfe {
		t.Errorf("bytes: %q", b)
	}
	if n, _ := e.Uint(5); n != 16 {
		t.Errorf("hex: %d", n)
	}
	if _, err := e.Uint(3); err == nil {
		t.Error("Uint on a string must fail")
	}
	if _, err := e.Bytes(0); err == nil {
		t.Error("Bytes on an integer must fail")
	}
	if len(e.SHA256) != 64 {
		t.Errorf("sha256 %q", e.SHA256)
	}
	for name, in := range map[string]string{
		"header":  "no header\nbyte(1)\n",
		"literal": "go test fuzz v1\nbyte(x)\n",
		"kind":    "go test fuzz v1\nfloat64(1.5)\n",
		"shape":   "go test fuzz v1\nhello\n",
	} {
		if _, err := ParseEntry("x", []byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestSanitiserNeverLeaksPlantedSecrets: no planted value, in any form, appears in
// the nuclei template or the ZAP request; the markers do.
func TestSanitiserNeverLeaksPlantedSecrets(t *testing.T) {
	s := sanitiser()
	for _, name := range []string{"secret-in-body-and-bearer", "secret-in-query-escaped", "email-and-host-in-body", "base64-of-secret"} {
		r := fixture(t, name)
		r.Forbid = nil
		out, err := s.Sanitise(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		nuc, err := out.Nuclei()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for kind, text := range map[string]string{"nuclei": string(nuc), "zap": string(out.ZAP())} {
			if c := s.Leaks(text); c != "" {
				t.Errorf("%s/%s: a registered %s value or host survived", name, kind, c)
			}
			for v := range plantedSecrets {
				for _, f := range variants(v) {
					if strings.Contains(text, f) {
						t.Errorf("%s/%s: planted value survived in the form %q", name, kind, f[:4]+"...")
					}
				}
			}
			for _, v := range plantedUnregistered {
				if strings.Contains(text, v) {
					t.Errorf("%s/%s: an unregistered value of a masked shape survived", name, kind)
				}
			}
			if strings.Contains(text, "PLANTED") {
				t.Errorf("%s/%s: the planted prefix survived", name, kind)
			}
		}
		if len(out.Classes) == 0 {
			t.Errorf("%s: nothing was replaced", name)
		}
	}
}

func TestFixtureBase64IsTheEncodingOfAPlantedSecret(t *testing.T) {
	r := fixture(t, "base64-of-secret")
	want := base64.RawURLEncoding.EncodeToString([]byte("planted-base64-secret-001"))
	if !strings.Contains(string(r.Body), want) {
		t.Fatalf("fixture does not carry the base64 form: update the fixture")
	}
}

// TestSanitiserShapeLayerWithoutRegistration: credentials the harness did not
// register are still masked by shape.
func TestSanitiserShapeLayerWithoutRegistration(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwbGFudGVkIn0.c2lnbmF0dXJl"
	r := Request{
		Source: Source{SHA256: strings.Repeat("a", 64)}, Method: "POST",
		Target: "/api/v1/x?api_key=ABCDEFGH12345678&format=json",
		Header: http.Header{
			"Authorization": {"Bearer ABCDEFGHIJKLMNOP"}, "X-Api-Key": {"zzzzzzzzzzzz"},
			"Cookie": {"kx_session=SESSIONVALUE123; csrf_token=CSRFVALUE12345"},
			"X-Kx":   {"kxpat_0123456789abcdefABCD"},
		},
		Body:        []byte(`{"password":"hunter2hunter2","token":"` + jwt + `","who":"a.b@c.example","u":"https://h.example/x","n":12345}`),
		ExpectClass: 4,
	}
	out, err := (&Sanitiser{}).Sanitise(r)
	if err != nil {
		t.Fatal(err)
	}
	nuc, _ := out.Nuclei()
	text := string(nuc) + string(out.ZAP())
	for _, v := range []string{"ABCDEFGH12345678", "ABCDEFGHIJKLMNOP", "zzzzzzzzzzzz", "SESSIONVALUE123", "CSRFVALUE12345", "kxpat_0123456789abcdefABCD", "hunter2hunter2", jwt, "a.b@c.example", "h.example"} {
		if strings.Contains(text, v) {
			t.Errorf("value of a masked shape survived: %.6s...", v)
		}
	}
	for _, c := range []Class{ClassToken, ClassKey, ClassPassword, ClassEmail, ClassHost} {
		if !strings.Contains(text, c.Marker()) {
			t.Errorf("marker %s missing", c.Marker())
		}
	}
	if !strings.Contains(text, "format=json") || !strings.Contains(text, `"n":12345`) {
		t.Error("harmless content must be kept")
	}
	if strings.Contains(text, "X-Forwarded") || strings.Contains(strings.ToLower(text), "content-length: 0") {
		t.Error("derived headers must not be written")
	}
}

func TestRefusals(t *testing.T) {
	base := func() Request {
		return Request{Source: Source{SHA256: strings.Repeat("b", 64)}, Method: "POST", Target: "/api/v1/x", Header: http.Header{}, ExpectClass: 4}
	}
	var ref *Refusal
	cases := map[string]func(*Request){
		"body over 8 KiB":         func(r *Request) { r.Body = []byte(strings.Repeat("a", MaxBody+1)) },
		"binary body (bytes)":     func(r *Request) { r.Body = []byte{0x00, 0xff, 0xfe} },
		"binary body (control)":   func(r *Request) { r.Body = []byte("a\x01b") },
		"template delimiters":     func(r *Request) { r.Body = []byte(`{"a":"{{7*7}}"}`) },
		"delimiters in target":    func(r *Request) { r.Target = "/x/{{y}}" },
		"method":                  func(r *Request) { r.Method = "CONNECT" },
		"target not absolute":     func(r *Request) { r.Target = "x" },
		"non-printable target":    func(r *Request) { r.Target = "/x\x00y" },
		"header with CRLF":        func(r *Request) { r.Header.Set("X-A", "a\r\nb: c") },
		"unbound forbidden value": func(r *Request) { r.Forbid = []string{"not-registered-value"} },
	}
	for name, mut := range cases {
		r := base()
		mut(&r)
		_, err := (&Sanitiser{}).Sanitise(r)
		if !errors.As(err, &ref) {
			t.Errorf("%s: want a refusal, got %v", name, err)
			continue
		}
		if strings.Contains(ref.Reason, "\x00") || strings.Contains(ref.Reason, "{{7*7}}") {
			t.Errorf("%s: the refusal reason repeats request bytes", name)
		}
	}
	// the boundary itself converts
	r := base()
	r.Body = []byte(strings.Repeat("a", MaxBody))
	if _, err := (&Sanitiser{}).Sanitise(r); err != nil {
		t.Errorf("a body of exactly %d bytes must convert: %v", MaxBody, err)
	}
	// a registered secret too short to mask safely
	if _, err := (&Sanitiser{Secrets: map[string]Class{"abc": ClassKey}}).Sanitise(base()); !errors.As(err, &ref) {
		t.Errorf("short secret: want a refusal, got %v", err)
	}
	// the binary fixture is refused with the binary reason
	if _, err := sanitiser().Sanitise(fixture(t, "binary-body")); !errors.As(err, &ref) || !strings.Contains(ref.Reason, "binary") {
		t.Errorf("binary fixture: %v", err)
	}
}

// TestFailClosedOnResidual: a secret the replacement cannot reach (here the text of
// a header NAME) is refused, never written.
func TestFailClosedOnResidual(t *testing.T) {
	s := &Sanitiser{Secrets: map[string]Class{"PLANTED-token-9f3a7c21d4e5": ClassToken}}
	r := Request{Source: Source{SHA256: strings.Repeat("c", 64)}, Method: "GET", Target: "/x", ExpectClass: 4,
		Header: http.Header{"X-Name-Planted-Token-9f3a7c21d4e5": {"v"}}}
	var ref *Refusal
	if _, err := s.Sanitise(r); !errors.As(err, &ref) {
		t.Fatalf("a secret in a header name must be refused, got %v", err)
	}
	if strings.Contains(ref.Reason, "9f3a7c21d4e5") {
		t.Error("the refusal repeats the secret")
	}
}

func TestNucleiTemplateSyntax(t *testing.T) {
	s := sanitiser()
	r := fixture(t, "secret-in-body-and-bearer")
	r.Forbid = []string{"PLANTED-secret-value-7c1e9a"}
	out, err := s.Sanitise(r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := out.Nuclei()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ID   string `yaml:"id"`
		Info struct {
			Name     string         `yaml:"name"`
			Severity string         `yaml:"severity"`
			Tags     string         `yaml:"tags"`
			Metadata map[string]any `yaml:"metadata"`
		} `yaml:"info"`
		HTTP []struct {
			Raw      []string `yaml:"raw"`
			Cond     string   `yaml:"matchers-condition"`
			Matchers []struct {
				Type     string   `yaml:"type"`
				Part     string   `yaml:"part"`
				Negative bool     `yaml:"negative"`
				Words    []string `yaml:"words"`
				DSL      []string `yaml:"dsl"`
			} `yaml:"matchers"`
		} `yaml:"http"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("template does not parse: %v\n%s", err, b)
	}
	if !strings.HasPrefix(doc.ID, "kx-repro-") || doc.ID != out.ID() {
		t.Errorf("id %q", doc.ID)
	}
	if !strings.Contains(doc.Info.Tags, "internal") || doc.Info.Metadata["internal"] != true {
		t.Errorf("template is not marked internal: %v %v", doc.Info.Tags, doc.Info.Metadata)
	}
	if doc.Info.Metadata["source_sha256"] != r.Source.SHA256 {
		t.Errorf("source sha256 not recorded: %v", doc.Info.Metadata["source_sha256"])
	}
	if len(doc.HTTP) != 1 || len(doc.HTTP[0].Raw) != 1 || doc.HTTP[0].Cond != "and" {
		t.Fatalf("http block: %+v", doc.HTTP)
	}
	raw := doc.HTTP[0].Raw[0]
	if !strings.HasPrefix(raw, "POST /api/v1/secrets/ HTTP/1.1\nHost: {{Hostname}}\n") {
		t.Errorf("raw request head: %q", raw[:60])
	}
	for _, want := range []string{"Authorization: Bearer {{token_pat}}", `"value":"{{key_pat}}"`, `"password":"{{password_pat}}"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("raw request lacks %q", want)
		}
	}
	ms := doc.HTTP[0].Matchers
	if len(ms) != 2 || ms[0].Type != "dsl" || ms[0].DSL[0] != "status_code >= 400 && status_code < 500" {
		t.Fatalf("status class matcher: %+v", ms)
	}
	if ms[1].Type != "word" || !ms[1].Negative || len(ms[1].Words) != 1 || ms[1].Words[0] != "{{key_pat}}" {
		t.Errorf("forbidden-effect matcher: %+v", ms[1])
	}
	// a template without a forbidden effect has the status matcher only
	r.Forbid = nil
	out2, _ := s.Sanitise(r)
	b2, _ := out2.Nuclei()
	if strings.Contains(string(b2), "negative") {
		t.Error("no forbidden effect, no negative matcher")
	}
	// no expected class: no template
	out2.ExpectClass = 0
	if _, err := out2.Nuclei(); err == nil {
		t.Error("a template without an expected status class must not be written")
	}
}

func TestZAPRequestShape(t *testing.T) {
	out, err := sanitiser().Sanitise(fixture(t, "secret-in-body-and-bearer"))
	if err != nil {
		t.Fatal(err)
	}
	z := string(out.ZAP())
	head, body, ok := strings.Cut(z, "\r\n\r\n")
	if !ok || !strings.HasPrefix(head, "POST /api/v1/secrets/ HTTP/1.1\r\nHost: {{host_pat}}\r\n") {
		t.Fatalf("zap head: %q", head)
	}
	if !strings.Contains(head, "Content-Length: ") || strings.Contains(body, "\r\n\r\n") {
		t.Errorf("zap framing: %q", z)
	}
	if strings.Contains(z, "Hostname") {
		t.Error("the ZAP host must be the class marker")
	}
}

func TestMaterialiseBindsMarkers(t *testing.T) {
	out, err := sanitiser().Sanitise(fixture(t, "secret-in-body-and-bearer"))
	if err != nil {
		t.Fatal(err)
	}
	vars := map[Class]string{ClassToken: "live-token", ClassKey: "live-key", ClassPassword: "live-pw"}
	m, target, h, body, err := out.Materialise(vars)
	if err != nil {
		t.Fatal(err)
	}
	if m != "POST" || target != "/api/v1/secrets/" || h.Get("Authorization") != "Bearer live-token" || !strings.Contains(string(body), `"value":"live-key"`) {
		t.Errorf("materialised: %s %s %v %s", m, target, h, body)
	}
	delete(vars, ClassKey)
	if _, _, _, _, err := out.Materialise(vars); err == nil {
		t.Error("a missing variable must be an error")
	}
}

func TestOpenAPIOpsAndInSpec(t *testing.T) {
	ops, err := OpenAPIOps([]byte("paths:\n  /api/v1/secrets:\n    get: {}\n    post: {}\n    parameters: []\n  /api/v1/secrets/{id}:\n    delete: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		m, p string
		want bool
	}{
		{"POST", "/api/v1/secrets/", true},
		{"POST", "/api/v1/secrets", true},
		{"DELETE", "/api/v1/secrets/{name}", true},
		{"DELETE", "/api/v1/secrets/42?x=1", true},
		{"PUT", "/api/v1/secrets/", false},
		{"GET", "/api/v1/nothing", false},
	} {
		if got := InSpec(ops, c.m, c.p); got != c.want {
			t.Errorf("%s %s: %v", c.m, c.p, got)
		}
	}
	if _, err := OpenAPIOps([]byte("paths: {}\n")); err == nil {
		t.Error("an empty document must be an error")
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	d, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		p := filepath.Dir(d)
		if p == d {
			t.Fatal("go.mod not found")
		}
		d = p
	}
}

// TestInventory: the walk classifies the corpus directories. The four converted
// targets must exist and have entries; an unclassified directory is logged, not
// failed (a repo-wide guard is report-only first, see the contract).
func TestInventory(t *testing.T) {
	inv, err := Walk(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	conv := 0
	for _, r := range inv.Rows {
		if r.Kind == Converted {
			conv++
			if r.Entries == 0 {
				t.Errorf("%s: converted target without entries", r.Dir)
			}
		}
	}
	if conv != 4 {
		t.Errorf("converted targets: %d, want 4", conv)
	}
	dirs, _ := inv.Totals()
	if sum := dirs[Converted] + dirs[ReachableNotConverted] + dirs[NotHTTP]; sum != len(inv.Rows) {
		t.Errorf("totals %d != rows %d", sum, len(inv.Rows))
	}
	for _, u := range inv.Unclassified {
		t.Logf("UNCLASSIFIED corpus directory (add a rule): %s", u)
	}
	if len(inv.Known) == 0 {
		t.Error("no test file with hostile.Known entries was found")
	}
	md := inv.Markdown()
	if !strings.Contains(md, "FuzzChiAuthzRouteDifferential") || !strings.Contains(md, "not HTTP-reachable (grouped by reason)") {
		t.Error("markdown lacks the converted row or the grouped section")
	}
	if strings.Contains(md, "go test fuzz") {
		t.Error("markdown must never carry entry content")
	}
}

func TestClassify(t *testing.T) {
	for dir, want := range map[string]Kind{
		"server/http/testdata/fuzz/FuzzHTTPRequestEchoCanary": Converted,
		"server/authzdiff/testdata/fuzz/FuzzAuthzSeq":         ReachableNotConverted,
		"server/faultops/testdata/fuzz/FuzzX":                 ReachableNotConverted,
		"server/grpc/testdata/fuzz/FuzzX":                     NotHTTP,
		"cli/cmd/testdata/fuzz/FuzzX":                         NotHTTP,
		"internal/saml/testdata/fuzz/FuzzX":                   NotHTTP,
	} {
		r, ok := Classify(dir)
		if !ok || r.Kind != want {
			t.Errorf("%s: %v %v", dir, r.Kind, ok)
		}
	}
	if _, ok := Classify("brand/new/testdata/fuzz/FuzzX"); ok {
		t.Error("an unknown directory must be reported as unclassified")
	}
}

// TestClassesListOnlyWhatIsUsed: a request with nothing to mask asks the owner for
// no variable; one token asks for exactly one.
func TestClassesListOnlyWhatIsUsed(t *testing.T) {
	r := Request{Source: Source{SHA256: strings.Repeat("d", 64)}, Method: "GET", Target: "/auth/x/login?return_to=%2F", Header: http.Header{}, ExpectClass: 3}
	out, err := (&Sanitiser{}).Sanitise(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Classes) != 0 {
		t.Errorf("classes %v for a request with nothing to mask", out.Classes)
	}
	r.Header.Set("Authorization", "Bearer ABCDEFGHIJKLMNOP")
	out, err = (&Sanitiser{}).Sanitise(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Classes) != 1 || out.Classes[0] != ClassToken {
		t.Errorf("classes %v, want [token_pat]", out.Classes)
	}
	b, _ := out.Nuclei()
	var doc struct {
		Info struct {
			Metadata struct {
				Variables []string `yaml:"variables"`
			} `yaml:"metadata"`
		} `yaml:"info"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Info.Metadata.Variables) != 1 {
		t.Errorf("variables %v (%v)", doc.Info.Metadata.Variables, err)
	}
}

// TestDocInventoryIsCurrent: the generated block of docs/fuzzing/repro-to-http.md is
// compared with the live inventory. Report-only: a new corpus directory or entry
// elsewhere must not fail an unrelated PR; the drift is logged for the next PR that
// touches this area to regenerate (go run ./scripts/fuzzing/repro2http/cmd/repro2http inventory .).
func TestDocInventoryIsCurrent(t *testing.T) {
	root := repoRoot(t)
	doc, err := os.ReadFile(filepath.Join(root, "docs", "fuzzing", "repro-to-http.md"))
	if err != nil {
		t.Fatal(err)
	}
	const begin, end = "<!-- BEGIN inventory (generated) -->\n", "\n<!-- END inventory -->"
	i, j := strings.Index(string(doc), begin), strings.Index(string(doc), end)
	if i < 0 || j < i {
		t.Fatal("the generated inventory block is missing from the doc")
	}
	inv, err := Walk(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimRight(string(doc[i+len(begin):j]), "\n"), strings.TrimRight(inv.Markdown(), "\n"); got != want {
		t.Logf("DRIFT: docs/fuzzing/repro-to-http.md inventory block is stale; regenerate it")
	}
}
