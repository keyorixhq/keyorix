package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testdata/core is a package core with a KeyorixCore, a same-named-field Other,
// the bareCoreForTest kit, seam_test.go (one case per rewrite and per "left"
// kind) and untouched_test.go (exported API only), stored as *.go.txt so linters
// do not treat the fixture as code; fixture strips the suffix.
// testdata/seam_test.go.golden.txt is seam_test.go after the rewrite.

func fixture(t *testing.T) map[string][]byte {
	t.Helper()
	srcs := map[string][]byte{}
	ents, err := os.ReadDir(filepath.Join("testdata", "core"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go.txt") {
			continue
		}
		b, err := os.ReadFile(filepath.Join("testdata", "core", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		srcs[strings.TrimSuffix(e.Name(), ".txt")] = b
	}
	return srcs
}

func wantLeft() string {
	return "literal with other fields=1, literal without &=1, now multi-assign=1, now value use=2, storage address=1, storage write=1"
}

func TestRewriteMatchesGoldenAndCountsLeft(t *testing.T) {
	res, err := rewrite("example.com/core", fixture(t), []string{"seam_test.go", "untouched_test.go"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "seam_test.go.golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seam, untouched := res[0], res[1]
	if !bytes.Equal(seam.out, golden) {
		t.Errorf("seam_test.go rewrite differs from golden:\n%s", seam.out)
	}
	// newCore 1, storageOnly 1, reads 2, clock 1, setClock 1+2 nested,
	// nestedLiteral 1+1 nested, leftAlone 1 (storage read inside a kept literal).
	if seam.edits != 11 {
		t.Errorf("seam_test.go: %d edits, want 11", seam.edits)
	}
	if got := formatLeft(seam.left); got != wantLeft() {
		t.Errorf("seam_test.go left = %q, want %q", got, wantLeft())
	}
	if untouched.edits != 0 || len(untouched.left) != 0 || !bytes.Equal(untouched.out, fixture(t)["untouched_test.go"]) {
		t.Errorf("untouched_test.go: %d edits, left %v, output changed", untouched.edits, untouched.left)
	}
}

// The rewritten package must still type-check, and a second run must find
// nothing more to rewrite while still counting what it leaves.
func TestRewriteOutputTypeChecksAndIsIdempotent(t *testing.T) {
	srcs := fixture(t)
	golden, err := os.ReadFile(filepath.Join("testdata", "seam_test.go.golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	srcs["seam_test.go"] = golden
	res, err := rewrite("example.com/core", srcs, []string{"seam_test.go"}, nil)
	if err != nil {
		t.Fatalf("rewritten fixture does not type-check: %v", err)
	}
	if res[0].edits != 0 || !bytes.Equal(res[0].out, golden) {
		t.Errorf("second run: %d edits, want 0 and unchanged output", res[0].edits)
	}
	if got := formatLeft(res[0].left); got != wantLeft() {
		t.Errorf("second run left = %q, want %q", got, wantLeft())
	}
}

func TestRewriteFailsClosed(t *testing.T) {
	broken := fixture(t)
	broken["seam_test.go"] = append(broken["seam_test.go"], []byte("\nfunc bad() { _ = undefinedThing }\n")...)
	if _, err := rewrite("example.com/core", broken, []string{"seam_test.go"}, nil); err == nil || !strings.Contains(err.Error(), "type-check") {
		t.Errorf("type error: err = %v, want a type-check error", err)
	}
	if _, err := rewrite("example.com/core", fixture(t), []string{"missing_test.go"}, nil); err == nil {
		t.Error("unknown target: want an error")
	}
	noKC := map[string][]byte{"a.go": []byte("package core\n")}
	if _, err := rewrite("example.com/core", noKC, nil, nil); err == nil || !strings.Contains(err.Error(), "no KeyorixCore") {
		t.Errorf("package without KeyorixCore: err = %v", err)
	}
}

// An outer edit whose gen does not render a nested edit must fail, not drop it.
func TestApplyRefusesToDropNestedEdit(t *testing.T) {
	src := []byte("package p\nvar x = f(g())\n")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	call := f.Decls[0].(*ast.GenDecl).Specs[0].(*ast.ValueSpec).Values[0].(*ast.CallExpr)
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	inner := edit{off(call.Args[0].Pos()), off(call.Args[0].End()), func(func(ast.Node) string) string { return "h()" }}
	keep := edit{off(call.Pos()), off(call.End()), func(sub func(ast.Node) string) string { return "k(" + sub(call.Args[0]) + ")" }}
	out, err := apply(src, []edit{inner, keep}, off)
	if err != nil || string(out) != "package p\nvar x = k(h())\n" {
		t.Errorf("nested render: %q, %v", out, err)
	}
	drop := edit{keep.start, keep.end, func(func(ast.Node) string) string { return "k()" }}
	if _, err := apply(src, []edit{inner, drop}, off); err == nil || !strings.Contains(err.Error(), "drop") {
		t.Errorf("dropped nested edit: err = %v, want a drop error", err)
	}
}

// run end to end: go list loads a throwaway module, -n writes nothing, and the
// write pass leaves exactly the golden file on disk.
func TestRunWritesThroughGoList(t *testing.T) {
	dir := t.TempDir()
	srcs := fixture(t)
	for n, b := range srcs {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/core\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "seam_test.go.golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("GOFLAGS", "-mod=mod")
	var out bytes.Buffer
	if err := run(".", []string{"seam_test.go"}, false, &out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile("seam_test.go"); !bytes.Equal(b, srcs["seam_test.go"]) {
		t.Error("-n changed seam_test.go")
	}
	want := "seam_test.go: 11 edits; left: " + wantLeft() + "\ndry run (-n): nothing written\n"
	if out.String() != want {
		t.Errorf("-n output = %q, want %q", out.String(), want)
	}
	if err := run(".", []string{"seam_test.go"}, true, &out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile("seam_test.go"); !bytes.Equal(b, golden) {
		t.Errorf("written seam_test.go differs from golden:\n%s", b)
	}
	if err := run(".", []string{"service.go"}, false, &out); err == nil || !strings.Contains(err.Error(), "not an in-package test file") {
		t.Errorf("non-test target: err = %v", err)
	}
}
