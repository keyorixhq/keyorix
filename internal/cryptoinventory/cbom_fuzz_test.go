package cryptoinventory

// FuzzCBOMOutput feeds the CBOM generator harness-chosen inventory states and
// checks the document it renders (ECBOM1). It does not use the hostile-backend
// harness (internal/fuzzutil/hostile): the generator has no network peer, so
// the Known mechanism is mirrored locally (cbomKnown + the reproducer test).
//
// Oracles (each returns a violation tag; cbomKnown matches the tag prefix plus
// the cause the oracle records):
//
//	C1 json      output is valid JSON, valid UTF-8, no raw control byte other
//	             than the indent newline, no raw '<' '>' '&' (XML/HTML-safe)
//	C2 shape     CycloneDX-shaped: bomFormat, specVersion 1.6, serialNumber,
//	             version, metadata, components array, validated against the
//	             vendored OFFICIAL 1.6 schema; every component has the required keys
//	C3 determ    same state + options -> same bytes, and the same document
//	             (modulo component order of the asset block) for a reversed and
//	             a rotated asset order
//	C4 nodrop    every asset appears exactly once (bom-ref keyorix:asset:<id>),
//	             with its Name carried verbatim (after JSON string coercion), or
//	             the generator returned an error
//	C5 refs      bom-refs are unique; every algorithmRef / signatureAlgorithmRef
//	             resolves to a component whose name is the algorithm the asset
//	             declares
//	C6 inject    no component or property object has a key outside the model:
//	             hostile strings stay string VALUES
//	C7 canary    (Build-level) canary values planted in key files, cert-file
//	             PEM bodies, env var values and SAML metadata never appear
//	C8 monotone  for one algorithm, the rendered quantum-risk score is
//	             non-increasing in key size, and a larger size is never
//	             "vulnerable" when a smaller one is not
//
// NOT verified: CBOM content truth (that the algorithm/size of a real server's
// key is what the document says), XML (the CBOM is JSON only), the CLI's file
// writing (emitJSONObject), the server HTTP layer, and Build's discovery logic
// beyond the canary check. C7 plants canaries only where the code promises
// never to read or echo them; a canary in a field the code documents as
// emitted (Name, Notes, Storage) is by design visible and is not asserted.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	schemakind "github.com/santhosh-tekuri/jsonschema/v6/kind"
)

const fuzzCanary = "kx-cbom-canary-7Qz91xPLm40"

var (
	fuzzSchemaOnce sync.Once
	fuzzSchema     *jsonschema.Schema
	fuzzSchemaErr  error
)

func fuzzCompileSchema() (*jsonschema.Schema, error) {
	fuzzSchemaOnce.Do(func() {
		c := jsonschema.NewCompiler()
		for file, id := range map[string]string{
			"bom-1.6.schema.json":  cdxBomID,
			"spdx.schema.json":     "http://cyclonedx.org/schema/spdx.schema.json",
			"jsf-0.82.schema.json": "http://cyclonedx.org/schema/jsf-0.82.schema.json",
		} {
			raw, err := os.ReadFile(filepath.Join(cdxSchemaDir, file))
			if err != nil {
				fuzzSchemaErr = err
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				fuzzSchemaErr = err
				return
			}
			if err := c.AddResource(id, doc); err != nil {
				fuzzSchemaErr = err
				return
			}
		}
		fuzzSchema, fuzzSchemaErr = c.Compile(cdxBomID)
	})
	return fuzzSchema, fuzzSchemaErr
}

// Seams for the planted-defect self-test (cbom_fuzz_selftest_test.go): the
// production implementations by default; a self-test swaps in a broken one and
// requires the matching oracle to go red.
var (
	fzGen    = func(inv Inventory, o CBOMOptions) ([]byte, error) { return inv.CBOM(o) }
	fzBuild  = Build
	fzAssess = func(p Policy, a Asset, now time.Time) Risk { return p.Assess(a, now) }
)

// ---- state decoding -------------------------------------------------------

type fzReader struct {
	b []byte
	i int
}

func (r *fzReader) byte() byte {
	if r.i >= len(r.b) {
		return 0
	}
	v := r.b[r.i]
	r.i++
	return v
}

var fzStrings = []string{
	"", "AES-256-GCM", "aes 256 gcm", "AES-256", "aes-256", "AES_256", "RSA", "RSA-2048", "ECDSA-P256", "unknown",
	"SHA-256", "SHA3-512", "HMAC-SHA256", "ML-KEM-768", "ed25519", "-", "---", "ünï", "\x00nul", "a\nb\r\nc\td",
	"</name><x>", "<script>alert(1)</script>", "&amp;&lt;", `"}],"injected":{"a":"b`, `\u0000\"`, "  ",
	"\xff\xfe invalid", "\xed\xa0\x80", "keyorix:asset:x", "keyorix:algo:aes-256", "tls.http", "1e400", "{{.}}", "${HOME}",
	strings.Repeat("A", 4096), "; ", "a; b",
}

// str picks a pool string or a fuzz-supplied one.
func (r *fzReader) str() string {
	sel := r.byte()
	if int(sel) < len(fzStrings) {
		return fzStrings[sel]
	}
	n := int(r.byte() % 24)
	end := min(r.i+n, len(r.b))
	s := string(r.b[r.i:end])
	r.i = end
	return s
}

var fzClasses = []Class{ClassKEK, ClassDEK, ClassRecoveryKey, ClassTLSCertificate, ClassSigningKey, ClassJWTKey,
	ClassWebAuthn, ClassAuditHMACKey, ClassSAMLCertificate, ClassDatabaseTLSCert, ClassBackupEncryption, "", "weird\n"}
var fzPrims = []string{"ae", "mac", "kdf", "signature", "hash", "pke", "", "bogus", "unknown"}
var fzSizes = []int{0, 1, 127, 128, 192, 255, 256, 260, 384, 521, 1024, 2047, 2048, 3072, 4096, 8192, -1, 1 << 30}

var fzNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func fzAsset(r *fzReader, idx int) Asset {
	a := Asset{
		Class:     fzClasses[int(r.byte())%len(fzClasses)],
		Primitive: fzPrims[int(r.byte())%len(fzPrims)],
		Algorithm: r.str(),
		Storage:   r.str(),
		Notes:     r.str(),
		Name:      r.str(),
	}
	// ID: unique by default so duplicate-ID states are an explicit choice.
	switch r.byte() % 4 {
	case 0:
		a.ID = fmt.Sprintf("a%d", idx)
	case 1:
		a.ID = r.str()
	case 2:
		a.ID = "dup"
	default:
		a.ID = fmt.Sprintf("a%d", idx) + r.str()
	}
	a.KeySizeBits = fzSizes[int(r.byte())%len(fzSizes)]
	fl := r.byte()
	a.Asymmetric, a.PostQuantum, a.CreatedAtEstimated = fl&1 != 0, fl&2 != 0, fl&4 != 0
	if fl&8 != 0 {
		t := fzNow.Add(-time.Duration(r.byte()) * 24 * time.Hour)
		a.CreatedAt = &t
	}
	if fl&16 != 0 {
		t := fzNow.Add(time.Duration(r.byte()) * 24 * time.Hour)
		a.ExpiresAt = &t
	}
	a.AssumedLifetimeDays = int(r.byte() % 3 * 40)
	if fl&32 != 0 {
		a.Certificate = &CertInfo{SubjectName: r.str(), IssuerName: r.str(), KeyAlgorithm: a.Algorithm,
			KeySizeBits: a.KeySizeBits, Curve: r.str(), SignatureAlgorithm: r.str(),
			NotBefore: fzNow.Add(-time.Hour), NotAfter: fzNow.Add(time.Hour)}
	}
	return a
}

func fzState(data []byte) Inventory {
	r := &fzReader{b: data}
	n := int(r.byte() % 12)
	if r.byte() == 53 { // rare very-many-components state
		n = 300
	}
	inv := Inventory{GeneratedAt: fzNow, Policy: DefaultPolicy()}
	// nil vs empty Assets is a deliberate state.
	if n > 0 || r.byte()%2 == 0 {
		inv.Assets = []Asset{}
	}
	for i := 0; i < n; i++ {
		a := fzAsset(r, i)
		if n == 300 { // many components: reuse a few algorithms, vary IDs
			a.Algorithm = fzStrings[i%7]
			a.ID = fmt.Sprintf("m%d", i)
		}
		a.Risk = inv.Policy.Assess(a, fzNow)
		inv.Assets = append(inv.Assets, a)
	}
	return inv
}

// ---- document model for the oracles --------------------------------------

type fzComp struct {
	Type   string          `json:"type"`
	BomRef string          `json:"bom-ref"`
	Name   string          `json:"name"`
	Props  []fzProp        `json:"properties"`
	Crypto json.RawMessage `json:"cryptoProperties"`
}
type fzProp struct{ Name, Value string }
type fzDoc struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      *int            `json:"version"`
	Metadata     json.RawMessage `json:"metadata"`
	Components   []fzComp        `json:"components"`
}

// coerce is what a JSON round trip does to a Go string (invalid UTF-8 -> U+FFFD).
func coerce(s string) string {
	b, _ := json.Marshal(s)
	var o string
	_ = json.Unmarshal(b, &o)
	return o
}

var (
	allowedCompKeys = map[string]bool{"type": true, "bom-ref": true, "name": true, "description": true,
		"cryptoProperties": true, "properties": true}
	allowedCryptoKeys = map[string]bool{"assetType": true, "algorithmProperties": true,
		"certificateProperties": true, "relatedCryptoMaterialProperties": true}
)

// checkDoc runs C1, C2, C4, C5, C6 against one rendered document. It returns
// the first violation, or "".
func checkDoc(inv Inventory, raw []byte) string {
	// C1
	if !json.Valid(raw) {
		return "C1/json-invalid"
	}
	if !utf8.Valid(raw) {
		return "C1/utf8-invalid"
	}
	for _, c := range raw {
		if c < 0x20 && c != '\n' {
			return fmt.Sprintf("C1/raw-control-byte-%#x", c)
		}
		if c == '<' || c == '>' || c == '&' {
			return "C1/raw-markup-byte"
		}
	}
	var doc fzDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "C2/unmarshal: " + err.Error()
	}
	// C2
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.SerialNumber == "" ||
		doc.Version == nil || len(doc.Metadata) == 0 || doc.Components == nil {
		return "C2/required-field-missing"
	}
	// C6 generic walk
	var g struct {
		Components []map[string]json.RawMessage `json:"components"`
	}
	_ = json.Unmarshal(raw, &g)
	for _, c := range g.Components {
		for k := range c {
			if !allowedCompKeys[k] {
				return "C6/inject-component-key"
			}
		}
		var cp map[string]json.RawMessage
		_ = json.Unmarshal(c["cryptoProperties"], &cp)
		for k := range cp {
			if !allowedCryptoKeys[k] {
				return "C6/inject-crypto-key"
			}
		}
		var props []map[string]json.RawMessage
		_ = json.Unmarshal(c["properties"], &props)
		for _, p := range props {
			if len(p) != 2 {
				return "C6/inject-property-key"
			}
		}
	}
	if sch, err := fuzzCompileSchema(); err != nil {
		return "HARNESS/schema-compile: " + err.Error()
	} else if v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw)); err != nil {
		return "C2/schema-unmarshal: " + err.Error()
	} else if err := sch.Validate(v); err != nil {
		// Each leaf cause separately: a Known leaf must not carry an unrelated
		// violation of the same document past the oracle.
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			return "C2/schema: " + firstLine(strings.ReplaceAll(err.Error(), "\n", " | "))
		}
		for _, l := range schemaLeaves(ve) {
			if tag, c := schemaLeafTag(inv, doc, l); !fzIsKnown(tag, c) {
				return tag
			}
		}
	}
	// C4: each asset exactly once, in the asset block.
	byRef := map[string][]fzComp{}
	for _, c := range doc.Components {
		byRef[c.BomRef] = append(byRef[c.BomRef], c)
	}
	for _, a := range inv.Assets {
		ref := coerce(assetRef(a.ID))
		cs := byRef[ref]
		if len(cs) != 1 {
			v := "C4/asset-dropped"
			if len(cs) > 1 {
				v = fmt.Sprintf("C4/asset-duplicated-%d", len(cs))
			}
			if !fzIsKnown(v, fzCause{Inv: inv, Asset: a, Ref: ref, N: len(cs)}) {
				return v
			}
			continue
		}
		if cs[0].Name != coerce(a.Name) {
			if v := "C4/asset-name-altered"; !fzIsKnown(v, fzCause{Inv: inv, Asset: a}) {
				return v
			}
			continue
		}
	}
	// C5: unique bom-refs.
	for ref, cs := range byRef {
		if len(cs) > 1 {
			if v := "C5/duplicate-bom-ref"; !fzIsKnown(v, fzCause{Inv: inv, Ref: ref, N: len(cs)}) {
				return v
			}
			continue
		}
	}
	// C5: algorithm refs resolve to the declared algorithm name.
	for _, a := range inv.Assets {
		cs := byRef[coerce(assetRef(a.ID))]
		if len(cs) != 1 {
			continue
		}
		var cp struct {
			Related *struct {
				AlgorithmRef string `json:"algorithmRef"`
			} `json:"relatedCryptoMaterialProperties"`
			Cert *struct {
				SigRef string `json:"signatureAlgorithmRef"`
			} `json:"certificateProperties"`
		}
		_ = json.Unmarshal(cs[0].Crypto, &cp)
		ref, want := "", a.Algorithm
		switch {
		case cp.Related != nil:
			ref = cp.Related.AlgorithmRef
		case cp.Cert != nil && a.Certificate != nil:
			// The key algorithm is carried as a property for certificates.
			for _, p := range cs[0].Props {
				if p.Name == "keyorix:key-algorithm-ref" {
					ref = p.Value
				}
			}
			if cp.Cert.SigRef != "" {
				sr := coerce(cp.Cert.SigRef)
				t := byRef[sr]
				if len(t) != 1 || t[0].Name != coerce(a.Certificate.SignatureAlgorithm) {
					c := fzCause{Inv: inv, Asset: a, Ref: sr, N: len(t)}
					if len(t) == 1 {
						c.Comp = t[0]
					}
					if v := "C5/sigalg-ref-resolves-to-other-algorithm"; !fzIsKnown(v, c) {
						return v
					}
					continue
				}
			}
		}
		if ref == "" {
			continue
		}
		ref = coerce(ref)
		t := byRef[ref]
		if len(t) != 1 {
			if v := "C5/algorithm-ref-unresolved"; !fzIsKnown(v, fzCause{Inv: inv, Asset: a, Ref: ref}) {
				return v
			}
			continue
		}
		cause := fzCause{Inv: inv, Asset: a, Ref: ref, Comp: t[0]}
		if t[0].Name != coerce(want) {
			if v := "C5/algorithm-ref-resolves-to-other-algorithm"; !fzIsKnown(v, cause) {
				return v
			}
			continue
		}
		if cp.Related != nil {
			var ap struct {
				Alg *struct {
					Primitive string `json:"primitive"`
				} `json:"algorithmProperties"`
			}
			_ = json.Unmarshal(t[0].Crypto, &ap)
			if ap.Alg == nil || ap.Alg.Primitive != fzPrim(a) {
				c := cause
				if ap.Alg != nil {
					c.Got = ap.Alg.Primitive
				}
				if v := "C5/algorithm-primitive-of-other-asset"; !fzIsKnown(v, c) {
					return v
				}
			}
		}
		if cp.Related != nil && a.Primitive != "hash" && a.KeySizeBits > 0 {
			var ap struct {
				Alg *struct {
					PS string `json:"parameterSetIdentifier"`
				} `json:"algorithmProperties"`
			}
			_ = json.Unmarshal(t[0].Crypto, &ap)
			if ap.Alg == nil || ap.Alg.PS != fmt.Sprint(a.KeySizeBits) {
				c := cause
				if ap.Alg != nil {
					c.Got = ap.Alg.PS
				}
				if v := "C5/algorithm-parameterset-of-other-asset"; !fzIsKnown(v, c) {
					return v
				}
			}
		}
	}
	return ""
}

// schemaLeaves returns the leaf causes of a schema validation error.
func schemaLeaves(e *jsonschema.ValidationError) []*jsonschema.ValidationError {
	if len(e.Causes) == 0 {
		return []*jsonschema.ValidationError{e}
	}
	var out []*jsonschema.ValidationError
	for _, c := range e.Causes {
		out = append(out, schemaLeaves(c)...)
	}
	return out
}

// schemaLeafTag names one leaf schema violation and records its cause: the
// duplicated component's bom-ref for uniqueItems on /components, the rendered
// value and algorithm bom-ref for an enum miss on an algorithm's primitive.
func schemaLeafTag(inv Inventory, doc fzDoc, l *jsonschema.ValidationError) (string, fzCause) {
	c := fzCause{Inv: inv}
	loc := l.InstanceLocation
	switch k := l.ErrorKind.(type) {
	case *schemakind.UniqueItems:
		if len(loc) == 1 && loc[0] == "components" && k.Duplicates[0] < len(doc.Components) {
			c.Ref = doc.Components[k.Duplicates[0]].BomRef
			for _, x := range doc.Components {
				if x.BomRef == c.Ref {
					c.N++
				}
			}
			return "C2/schema-duplicate-components", c
		}
	case *schemakind.Enum:
		if len(loc) == 5 && loc[0] == "components" && loc[2] == "cryptoProperties" &&
			loc[3] == "algorithmProperties" && loc[4] == "primitive" {
			if i, err := strconv.Atoi(loc[1]); err == nil && i < len(doc.Components) {
				c.Ref, c.Comp = doc.Components[i].BomRef, doc.Components[i]
				c.Got, _ = k.Got.(string)
				return "C2/schema-primitive-not-in-enum", c
			}
		}
	}
	return "C2/schema: /" + strings.Join(loc, "/") + ": " + firstLine(strings.ReplaceAll(l.Error(), "\n", " | ")), c
}

// fzPrim is the primitive an algorithm component built from a carries.
func fzPrim(a Asset) string {
	if a.Primitive == "" {
		return "unknown"
	}
	return a.Primitive
}

// fzParamSet is the parameterSetIdentifier an algorithm component built from a
// carries ("" when omitted).
func fzParamSet(a Asset) string {
	switch {
	case a.Primitive == "hash":
		return digestBits(a.Algorithm)
	case a.KeySizeBits > 0:
		return fmt.Sprint(a.KeySizeBits)
	}
	return ""
}

// firstBySlug is the first asset of inv whose algorithm bom-ref is ref: the
// one whose attributes the merged algorithm component carries (#5675).
func firstBySlug(inv Inventory, ref string) (Asset, bool) {
	for _, a := range inv.Assets {
		if coerce(algoRef(a)) == ref {
			return a, true
		}
	}
	return Asset{}, false
}

// inputsWithRef counts the assets of inv whose (JSON-coerced) asset bom-ref is
// ref: more than one means the INPUT carries a duplicate ID (#5676).
func inputsWithRef(inv Inventory, ref string) int {
	n := 0
	for _, a := range inv.Assets {
		if coerce(assetRef(a.ID)) == ref {
			n++
		}
	}
	return n
}

func firstLine(s string) string {
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

// canonical returns the document with the asset block order normalised: all
// components sorted by their own marshalled bytes.
func canonical(raw []byte) (string, error) {
	var g map[string]json.RawMessage
	if err := json.Unmarshal(raw, &g); err != nil {
		return "", err
	}
	var comps []json.RawMessage
	if err := json.Unmarshal(g["components"], &comps); err != nil {
		return "", err
	}
	ss := make([]string, len(comps))
	for i, c := range comps {
		var v any
		_ = json.Unmarshal(c, &v)
		b, _ := json.Marshal(v)
		ss[i] = string(b)
	}
	sort.Strings(ss)
	delete(g, "components")
	b, _ := json.Marshal(g)
	return string(b) + "\n" + strings.Join(ss, "\n"), nil
}

// evaluate runs every CBOM-layer oracle on one state.
func evaluate(inv Inventory) string {
	opts := CBOMOptions{SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", Timestamp: fzNow, ServerVersion: "v"}
	a, err := fzGen(inv, opts)
	if err != nil {
		return "" // generator refused the state: allowed (no silent drop)
	}
	if v := checkDoc(inv, a); v != "" {
		return v
	}
	// C3 same state, same bytes.
	b, err := fzGen(inv, opts)
	if err != nil || !bytes.Equal(a, b) {
		return "C3/same-state-different-bytes"
	}
	// C3 input order. Reversal and rotation of the asset slice.
	ca, _ := canonical(a)
	for name, perm := range map[string]func([]Asset) []Asset{
		"reverse": func(s []Asset) []Asset {
			o := make([]Asset, len(s))
			for i := range s {
				o[len(s)-1-i] = s[i]
			}
			return o
		},
		"rotate": func(s []Asset) []Asset {
			if len(s) == 0 {
				return s
			}
			return append(append([]Asset{}, s[1:]...), s[0])
		},
	} {
		p := inv
		p.Assets = perm(inv.Assets)
		pb, err := fzGen(p, opts)
		if err != nil {
			return "C3/order-changes-error"
		}
		cp, _ := canonical(pb)
		if cp != ca {
			// Same check on a state whose same-slug assets agree on the
			// algorithm attributes: a residual difference is not the
			// algorithm-merge finding.
			h := harmonise(inv)
			ha, _ := fzGen(h, opts)
			h.Assets = perm(h.Assets)
			hb, _ := fzGen(h, opts)
			c1, _ := canonical(ha)
			c2, _ := canonical(hb)
			if c1 != c2 {
				return "C3/order-dependent-after-harmonise-" + name
			}
			if v := "C3/order-dependent-algorithm-merge"; !fzIsKnown(v, fzCause{Inv: inv}) {
				return v
			}
		}
	}
	return ""
}

// harmonise makes every asset that shares an algorithm slug agree on the
// attributes an algorithm component is built from (first asset wins).
func harmonise(inv Inventory) Inventory {
	out := inv
	out.Assets = append([]Asset(nil), inv.Assets...)
	first := map[string]Asset{}
	sigFirst := map[string]*CertInfo{}
	for i, a := range out.Assets {
		ref := algoRef(a)
		f, ok := first[ref]
		if !ok {
			first[ref] = a
			f = a
		}
		a.Algorithm, a.Primitive, a.KeySizeBits, a.Asymmetric, a.PostQuantum = f.Algorithm, f.Primitive, f.KeySizeBits, f.Asymmetric, f.PostQuantum
		if a.Certificate != nil {
			c := *a.Certificate
			c.Curve = "" // the curve rides on whichever asset came first: same merge class
			sr := sigAlgoRef(c.SignatureAlgorithm)
			if g, ok := sigFirst[sr]; ok {
				c.SignatureAlgorithm = g.SignatureAlgorithm
			} else {
				cc := c
				sigFirst[sr] = &cc
			}
			a.Certificate = &c
		}
		out.Assets[i] = a
	}
	return out
}

// monotone is C8, checked on the rendered document.
func monotone(alg string, asym bool, sizes []int) string {
	inv := Inventory{GeneratedAt: fzNow, Policy: DefaultPolicy()}
	for i, s := range sizes {
		a := Asset{ID: fmt.Sprintf("s%d", i), Name: "n", Class: ClassKEK, Primitive: "ae", Algorithm: alg,
			KeySizeBits: s, Asymmetric: asym, Storage: "x"}
		a.Risk = fzAssess(inv.Policy, a, fzNow)
		inv.Assets = append(inv.Assets, a)
	}
	raw, err := fzGen(inv, CBOMOptions{SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"})
	if err != nil {
		return ""
	}
	var doc fzDoc
	_ = json.Unmarshal(raw, &doc)
	score, vuln := map[int]int{}, map[int]bool{}
	for i, s := range sizes {
		for _, c := range doc.Components {
			if c.BomRef != assetRef(fmt.Sprintf("s%d", i)) {
				continue
			}
			for _, p := range c.Props {
				switch p.Name {
				case "keyorix:quantum-risk-score":
					var n int
					_, _ = fmt.Sscan(p.Value, &n)
					score[s] = n
				case "keyorix:quantum-vulnerable":
					vuln[s] = p.Value == "true"
				}
			}
		}
	}
	for _, s1 := range sizes {
		for _, s2 := range sizes {
			if s1 < s2 && (score[s2] > score[s1] || (vuln[s2] && !vuln[s1])) {
				if s1 <= 0 { // 0 means "size not recorded": a separate, triaged class
					if v := "C8/non-monotone-unsized"; !fzIsKnown(v, fzCause{Inv: inv}) {
						return v
					}
					continue
				}
				return fmt.Sprintf("C8/non-monotone-%s-%d-%d", alg, s1, s2)
			}
		}
	}
	return ""
}

// canaryCheck is C7: Build over inputs whose files and env hold canaries in
// places the code promises never to read or echo.
func canaryCheck(t *testing.T, r *fzReader) string {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	t.Setenv("KX_CBOM_FUZZ_SECRET_ENV", fuzzCanary+"-env")
	keyFile := write("tls.key", "-----BEGIN PRIVATE KEY-----\n"+fuzzCanary+"-key\n-----END PRIVATE KEY-----\n")
	dekFile := write("dek.key", fuzzCanary+"-dek")
	// A certificate file that is not a certificate: block bodies and trailing
	// junk carry canaries; parse errors must not echo them.
	badCert := write("bad.pem", "garbage "+fuzzCanary+"-junk\n-----BEGIN CERTIFICATE-----\n"+fuzzCanary+"-b64\n-----END CERTIFICATE-----\n")
	combined := write("combined.pem", "-----BEGIN PRIVATE KEY-----\n"+fuzzCanary+"-comb\n-----END PRIVATE KEY-----\n")
	provider := []string{"password", "file", "env", "exec", "shamir"}[int(r.byte())%5]
	providerRef := "KX_CBOM_FUZZ_SECRET_ENV" // env: the variable name; its value is the canary
	if provider == "file" {
		providerRef = write("kek.key", fuzzCanary+"-kek") // file: the path; its content is the canary
	}
	in := Inputs{
		EncryptionEnabled: true, KeyProvider: provider,
		KeyProviderRef: providerRef, DEKPath: dekFile,
		TLS: []TLSInput{{Name: "http", CertFile: badCert, KeyFile: keyFile}, {Name: "grpc", CertFile: combined, KeyFile: keyFile}},
		SAML: []SAMLInput{{Name: r.str(), Metadata: []byte("<EntityDescriptor><Secret>" + fuzzCanary + "-saml</Secret></EntityDescriptor>"),
			MetadataErr: ""}, {Name: r.str(), MetadataErr: "read failed"}},
		Database:    &DatabaseTLSInput{SSLMode: "verify-full", RootCertFile: badCert, ClientCertFile: combined, ClientKeyFile: keyFile},
		OIDCIssuers: []string{r.str()}, WebAuthnEnabled: true, WebAuthnRPID: r.str(),
		Recovery: &RecoveryInput{KeyVersion: 1, CreatedAt: fzNow},
		Backup:   &BackupInput{EncryptionEnabled: true, ShamirShareFiles: 2},
	}
	inv := fzBuild(in, DefaultPolicy(), fzNow)
	raw, err := fzGen(inv, CBOMOptions{})
	if err != nil {
		return ""
	}
	if v := checkDoc(inv, raw); v != "" {
		return "BUILD/" + v
	}
	if bytes.Contains(raw, []byte(fuzzCanary)) {
		return "C7/canary-in-cbom"
	}
	js, _ := json.Marshal(inv)
	if bytes.Contains(js, []byte(fuzzCanary)) {
		return "C7/canary-in-inventory-json"
	}
	return ""
}

// cbomKnown mirrors hostile.Known for this non-network target: a triaged,
// still-open finding. A violation is suppressed only when its tag starts with
// Prefix AND When (if set) says the cause is the triaged one, so the same tag
// from any other cause still fails the run. The reproducer test replays Repro
// with the entry off (it must still fire) and on (it must be suppressed).
type cbomKnown struct {
	ID, Class, Prefix string
	Issue             int                  // the GitHub issue the finding is filed as
	When              func(c fzCause) bool // nil: the prefix alone is the cause (the oracle already gates it)
	Repro             func() string        // runs the oracle(s); returns the violation
}

// fzCause is what an oracle knows about one violation, for cbomKnown.When.
type fzCause struct {
	Inv   Inventory
	Asset Asset  // the asset under check (asset-level oracles)
	Ref   string // the bom-ref involved (JSON-coerced)
	N     int    // how many components carry Ref
	Comp  fzComp // the component Ref resolved to
	Got   string // the rendered value the oracle rejected
}

var cbomKnowns []cbomKnown

func fzIsKnown(v string, c fzCause) bool {
	for _, k := range cbomKnowns {
		if strings.HasPrefix(v, k.Prefix) && (k.When == nil || k.When(c)) {
			return true
		}
	}
	return false
}

// fzReport fails on any violation: the oracles have already dropped the ones a
// Known entry matched, with their cause, so there is nothing to re-filter here.
func fzReport(t *testing.T, v string) {
	if v != "" {
		t.Fatalf("%s", v)
	}
}

func FuzzCBOMOutput(f *testing.F) {
	for _, s := range [][]byte{
		{}, {0}, {3, 1, 1, 6, 1, 2, 3}, {5, 1, 0, 0, 0, 1, 1, 1, 2, 3, 4, 2, 3, 4},
		{2, 1, 3, 1, 1, 2, 0, 2, 0, 2, 0, 2, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2},
		{4, 0, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35},
		{4, 0, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40},
		[]byte("\x06\x01\x00\x01\x02\xfa\x05hello\x00\x03\xfa\x05hello"),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fzReport(t, evaluate(fzState(data)))
		r := &fzReader{b: data}
		if len(data) > 0 {
			r.i = int(data[0]) % len(data)
		}
		alg := r.str()
		var sizes []int
		for range 4 {
			sizes = append(sizes, fzSizes[int(r.byte())%len(fzSizes)])
		}
		fzReport(t, monotone(alg, r.byte()%2 == 0, sizes))
		if len(data)%7 == 0 { // Build-level canary check on a subset: it writes files
			fzReport(t, canaryCheck(t, r))
		}
	})
}
