package crypto

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fastKDFTag = "keyorix_fuzz_fastkdf"

// fastKDFTagAllowed lists where the tag may be spelled out: its two build-constraint
// files and this guard, fuzz tooling that builds fuzz binaries, and prose.
func fastKDFTagAllowed(rel string) bool {
	switch {
	case rel == "internal/crypto/kdf_fuzz_fast.go",
		rel == "internal/crypto/kdf_fuzz_off.go",
		rel == "internal/crypto/kdf_fuzz_fast_guard_test.go":
		return true
	case strings.HasPrefix(rel, "scripts/fuzzing/"),
		strings.HasPrefix(rel, "docs/"),
		strings.HasPrefix(rel, "changelog.d/"):
		return true
	}
	return false
}

func firstLine(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(b), "\n")
	return first
}

// TestFastKDFTagIsConfinedToFuzzTooling is the guard for kdf_fuzz_fast.go, which
// lowers every KEK derivation to 64 PBKDF2 rounds when built with its tag. The tag
// must be that file's only build constraint, and must not appear in any tracked file
// a release is built from (Makefile, Dockerfile, workflows, packaging, release
// config, other Go files). It reads every file git tracks, so no directory is
// skipped, and a file it cannot read fails the test instead of being passed over.
func TestFastKDFTagIsConfinedToFuzzTooling(t *testing.T) {
	root := repoRoot(t)

	if got, want := firstLine(t, filepath.Join(root, "internal", "crypto", "kdf_fuzz_fast.go")), "//go:build "+fastKDFTag; got != want {
		t.Fatalf("kdf_fuzz_fast.go must start with exactly %q, got %q", want, got)
	}
	if got, want := firstLine(t, filepath.Join(root, "internal", "crypto", "kdf_fuzz_off.go")), "//go:build !"+fastKDFTag; got != want {
		t.Fatalf("kdf_fuzz_off.go must start with exactly %q, got %q", want, got)
	}

	cmd := exec.Command("git", "-C", root, "ls-files", "-z")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("not a git checkout (git ls-files: %v)", err)
	}
	var bad []string
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel == "" || fastKDFTagAllowed(rel) {
			continue
		}
		path := filepath.Join(root, filepath.FromSlash(rel))
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("tracked file %s: %v", rel, err)
		}
		if !fi.Mode().IsRegular() {
			continue // a symlink's target is a tracked file of its own; a submodule has no content here
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", rel, err)
		}
		if bytes.Contains(b, []byte(fastKDFTag)) {
			bad = append(bad, rel)
		}
	}
	if len(bad) != 0 {
		t.Fatalf("build tag %s lowers the KEK work factor and may only appear in scripts/fuzzing, docs and changelog.d (and its own files); found in: %v", fastKDFTag, bad)
	}
}

// TestKEKIterationsIsAssignedOnlyByTheFuzzFile closes the other way round: the tag
// is not the only route to a weak KEK, any assignment to kekIterations is. Outside
// kdf_fuzz_fast.go (and its declaration) none may exist in this package.
func TestKEKIterationsIsAssignedOnlyByTheFuzzFile(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || e.Name() == "kdf_fuzz_fast.go" {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		isVar := func(x ast.Expr) bool {
			id, ok := x.(*ast.Ident)
			return ok && id.Name == "kekIterations"
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.AssignStmt:
				for _, l := range s.Lhs {
					if isVar(l) {
						t.Errorf("%s: kekIterations is assigned; only kdf_fuzz_fast.go may do that", fset.Position(s.Pos()))
					}
				}
			case *ast.IncDecStmt:
				if isVar(s.X) {
					t.Errorf("%s: kekIterations is modified; only kdf_fuzz_fast.go may do that", fset.Position(s.Pos()))
				}
			case *ast.UnaryExpr:
				if s.Op == token.AND && isVar(s.X) {
					t.Errorf("%s: the address of kekIterations is taken; only kdf_fuzz_fast.go may change it", fset.Position(s.Pos()))
				}
			}
			return true
		})
	}
}

// TestKEKIterationsIsProductionWorkFactor pins that a build without the tag derives
// with PBKDF2Iterations. It cannot be skipped by a wrong default: only a fuzz build
// (fuzzFastKDFBuild, a constant the tag file sets) is exempt.
func TestKEKIterationsIsProductionWorkFactor(t *testing.T) {
	if fuzzFastKDFBuild {
		t.Skipf("fuzz build: KEKIterations()=%d", KEKIterations())
	}
	if KEKIterations() != PBKDF2Iterations {
		t.Fatalf("KEKIterations() = %d, want PBKDF2Iterations = %d", KEKIterations(), PBKDF2Iterations)
	}
}
