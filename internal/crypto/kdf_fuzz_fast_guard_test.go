package crypto

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
		rel == "CHANGELOG.md", // changelog.d fragments land here at release
		rel == "internal/crypto/kdf_fuzz_fast_guard_test.go":
		return true
	case strings.HasPrefix(rel, "scripts/fuzzing/"),
		strings.HasPrefix(rel, "docs/"),
		strings.HasPrefix(rel, "changelog.d/"):
		return true
	}
	return false
}

// TestFastKDFTagAllowed_ProseAtRelease pins the one allow-list entry the release PR
// needs: scripts/changelog-assemble.sh moves every changelog.d fragment into
// CHANGELOG.md, so a fragment that names the tag (fuzz-fast-kdf-tag.md does) puts it
// in CHANGELOG.md, and the guard above must still pass on that tree. It also pins
// that code and packaging stay refused.
func TestFastKDFTagAllowed_ProseAtRelease(t *testing.T) {
	for _, rel := range []string{"CHANGELOG.md", "changelog.d/x.md", "docs/x.md", "scripts/fuzzing/run.sh"} {
		if !fastKDFTagAllowed(rel) {
			t.Errorf("%s must be allowed to name the tag (prose or fuzz tooling)", rel)
		}
	}
	for _, rel := range []string{"Makefile", "Dockerfile", "internal/crypto/kdf.go", "CHANGELOG.md.bak", "docs.go"} {
		if fastKDFTagAllowed(rel) {
			t.Errorf("%s must not be allowed to name the tag", rel)
		}
	}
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
// What it skips: it reads only tracked files (an untracked or out-of-repo build
// recipe, GOFLAGS in an environment, is covered by
// TestFastKDFTagRefusesNonTestBinary instead), and it skips entirely when git
// ls-files fails (a source tarball without .git). CI always runs it in a clone.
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
	for rel := range strings.SplitSeq(string(out), "\x00") {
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
		t.Fatalf("build tag %s lowers the KEK work factor and may only appear in scripts/fuzzing, docs, changelog.d and CHANGELOG.md (and its own files); found in: %v", fastKDFTag, bad)
	}
}

// TestKEKIterationsIsAssignedOnlyByTheFuzzFile closes the other way round: the tag
// is not the only route to a weak KEK, any assignment to kekIterations is. Outside
// kdf_fuzz_fast.go (and its declaration) none may exist in this package.
// The check is syntactic. It recognises an assignment (=, op=, a tuple), ++/-- and
// taking the address (&kekIterations) in any .go file of this
// directory, tests included. It does not see writes through //go:linkname, unsafe
// pointer arithmetic or reflection, nor anything in another package.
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

// TestFastKDFTagRefusesNonTestBinary checks the runtime half of the guard: the tag
// can still reach a build through routes no tracked file shows (GOFLAGS in a
// builder's environment, go install -tags, an out-of-repo package recipe), so a
// non-test binary built with it must refuse to start. It builds the probe in
// internal/fastkdfprobe twice: with the tag the probe must exit non-zero and say
// "refusing to start" (and never print the weak work factor); without it the probe
// must print PBKDF2Iterations. It does not cover a binary whose own code imports
// testing and calls testing.Init/MainStart to pose as a test binary.
func TestFastKDFTagRefusesNonTestBinary(t *testing.T) {
	dir := t.TempDir()
	build := func(name, tags string) string {
		t.Helper()
		bin := filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-tags="+tags, "-o", bin, "./internal/fastkdfprobe") // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- fixed arguments, builds this package's own probe
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build -tags=%q fastkdfprobe: %v\n%s", tags, err, out)
		}
		return bin
	}

	tagged := build("probe-fast", fastKDFTag)
	out, err := exec.Command(tagged).CombinedOutput() // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs the probe this test just built
	if err == nil {
		t.Fatalf("a non-test binary built with %s started (exit 0) and printed %q; it must refuse to start", fastKDFTag, out)
	}
	if !strings.Contains(string(out), "refusing to start") {
		t.Fatalf("tagged probe failed (%v) without the refusal message: %q", err, out)
	}
	if strings.Contains(string(out), "\n64\n") || strings.HasPrefix(string(out), "64\n") {
		t.Fatalf("tagged probe ran main with the fast work factor before failing: %q", out)
	}

	plain := build("probe-plain", "")
	out, err = exec.Command(plain).Output() // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs the probe this test just built
	if err != nil {
		t.Fatalf("untagged probe: %v", err)
	}
	if got, want := strings.TrimSpace(string(out)), strconv.Itoa(PBKDF2Iterations); got != want {
		t.Fatalf("untagged probe printed %q, want %s", got, want)
	}
}
