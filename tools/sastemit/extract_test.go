package sastemit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const synthMod = "example.test/synth"

// synthetic module: server/http is an entry package; internal/dead is not
// called from any entry function.
var synthFiles = map[string]string{
	"go.mod": "module " + synthMod + "\n\ngo 1.22\n",
	"server/http/h.go": `package http

import (
	"example.test/synth/internal/parse"
	"example.test/synth/internal/auth"
)

func Handler(b []byte, n, m int) {
	parse.Decode(b)
	parse.Covered(b)
	parse.Walled(b)
	_ = make([]byte, n*m)
	_ = make([]byte, 4*8)
	_ = auth.CanAccess("x")
}
`,
	"internal/parse/p.go": `package parse

import (
	"archive/zip"
	"bytes"
)

func Decode(b []byte) { _, _ = zip.NewReader(bytes.NewReader(b), 1) }

func Covered(b []byte) { _, _ = zip.NewReader(bytes.NewReader(b), 1) }

func Walled(b []byte) {
	_ = Verify(b)
	_, _ = zip.NewReader(bytes.NewReader(b), 1)
}

func Verify(b []byte) error { return nil }
`,
	"internal/parse/p_test.go": `package parse

import "testing"

func FuzzCovered(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) { Covered(b) }) }
`,
	"internal/auth/a.go": `package auth

func CanAccess(who string) bool { return who == "" }
`,
	"internal/dead/d.go": `package dead

import "archive/zip"
import "bytes"

func Orphan(b []byte) { _, _ = zip.NewReader(bytes.NewReader(b), 1) }
`,
	"scripts/x/x.go": `package x

import "archive/zip"
import "bytes"

func Tool(b []byte) { _, _ = zip.NewReader(bytes.NewReader(b), 1) }
`,
}

func writeSynth(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range synthFiles {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func synthScan() []ScanRow {
	return []ScanRow{
		{File: "internal/parse/p.go", Line: 8, Func: "Decode", Class: "archive", Reach: true},
		{File: "internal/parse/p.go", Line: 10, Func: "Covered", Class: "archive", Reach: true},
		{File: "internal/parse/p.go", Line: 14, Func: "Walled", Class: "archive", Reach: true},
		{File: "internal/dead/d.go", Line: 6, Func: "Orphan", Class: "archive"},
		{File: "scripts/x/x.go", Line: 6, Func: "Tool", Class: "archive"},
		{File: "internal/parse/p.go", Line: 8, Func: "Decode", Class: "reflect"},
	}
}

func byFunc(ts []Tuple) map[string]Tuple {
	m := map[string]Tuple{}
	for _, t := range ts {
		m[t.Func+"|"+t.Class] = t
	}
	return m
}

func TestExtractDefaultFilter(t *testing.T) {
	root := writeSynth(t)
	res, err := Extract(Options{Root: root, Module: synthMod, Scan: synthScan()})
	if err != nil {
		t.Fatal(err)
	}
	got := byFunc(res.Tuples)
	for _, want := range []string{"Decode|archive", "Handler|alloc-mul", "CanAccess|authz-name"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing tuple %s; got %v", want, keys(got))
		}
	}
	for _, drop := range []string{"Covered|archive", "Walled|archive", "Orphan|archive", "Tool|archive"} {
		if _, ok := got[drop]; ok {
			t.Errorf("tuple %s should have been filtered", drop)
		}
	}
	for reason, n := range map[string]int{"has-harness": 1, "gated": 1, "unreachable": 1, "non-product": 1} {
		if res.Dropped[reason] != n {
			t.Errorf("dropped[%s] = %d, want %d (%v)", reason, res.Dropped[reason], n, res.Dropped)
		}
	}
	if res.Skipped["no-template"] != 1 {
		t.Errorf("skipped = %v, want one no-template row", res.Skipped)
	}
}

func TestExtractAllKeepsEveryRowAndMarksIt(t *testing.T) {
	root := writeSynth(t)
	res, err := Extract(Options{Root: root, Module: synthMod, Scan: synthScan(), All: true})
	if err != nil {
		t.Fatal(err)
	}
	got := byFunc(res.Tuples)
	if c := got["Covered|archive"]; c.Harness != "yes:name" {
		t.Errorf("Covered harness = %q, want yes:name", c.Harness)
	}
	if w := got["Walled|archive"]; !w.Gated {
		t.Errorf("Walled should be gated")
	}
	if o := got["Orphan|archive"]; o.Reach {
		t.Errorf("Orphan should be unreachable")
	}
	if _, ok := got["Tool|archive"]; ok {
		t.Errorf("a scripts/ row is not product code and stays out even with -all")
	}
}

func TestExtractAllocMulNeedsNonConstantProduct(t *testing.T) {
	root := writeSynth(t)
	res, err := Extract(Options{Root: root, Module: synthMod, Scan: nil})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tu := range res.Tuples {
		if tu.Class == ClassAllocMul {
			n++
		}
	}
	if n != 1 {
		t.Errorf("alloc-mul tuples = %d, want 1 (n*m yes, 4*8 no)", n)
	}
}

func TestExtractIDStableUnderLineShift(t *testing.T) {
	a := makeID("f.go", "F", "archive", 1)
	if a != makeID("f.go", "F", "archive", 1) || a == makeID("f.go", "F", "archive", 2) {
		t.Fatalf("id must depend on the ordinal and nothing else")
	}
}

func TestParityHarnessCoversAnyValueMethod(t *testing.T) {
	c := newCoverage(synthMod)
	root := t.TempDir()
	src := "package authzdiff\n\nfunc TestSweep(t int) { w.AuthorizeSecret() }\n"
	p := filepath.Join(root, "x_test.go")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f := parseFile(t, p)
	c.addTest("server/authzdiff/x_test.go", f)
	c.close()
	if !c.covers("internal/core/authz.go", "(KeyorixCore).AuthorizeSecret") {
		t.Errorf("a parity-harness call should cover the method in any package")
	}
	if c.covers("internal/core/authz.go", "(KeyorixCore).AuthorizeOther") {
		t.Errorf("an unnamed method must not be covered")
	}
}

func TestTupleTSVRoundTrip(t *testing.T) {
	in := []Tuple{{ID: "se00000001", Kind: KindParser, Class: "archive", Func: "(T).F", File: "a/b.go", Line: 3, Reach: true,
		Harness: "no", Severity: 8, Score: 24, Detail: "tab\there"}}
	var sb strings.Builder
	if err := WriteTSV(&sb, in); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "t.tsv")
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := ReadTSV(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].ID != in[0].ID || out[0].Func != "(T).F" || !out[0].Reach || out[0].Detail != "tab here" {
		t.Errorf("round trip changed the tuple: %+v", out)
	}
}

func keys(m map[string]Tuple) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
