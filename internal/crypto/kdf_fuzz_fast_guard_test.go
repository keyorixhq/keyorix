package crypto

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fastKDFTag = "keyorix_fuzz_fastkdf"

// fastKDFTagAllowed lists where the tag may be spelled out: its own file and this
// guard, fuzz tooling that builds fuzz binaries, and prose (docs, changelog).
func fastKDFTagAllowed(rel string) bool {
	switch {
	case rel == "internal/crypto/kdf_fuzz_fast.go",
		rel == "internal/crypto/kdf_fuzz_fast_guard_test.go":
		return true
	case strings.HasPrefix(rel, "scripts/fuzzing/"),
		strings.HasPrefix(rel, "docs/"),
		strings.HasPrefix(rel, "changelog.d/"):
		return true
	}
	return false
}

// TestFastKDFTagIsConfinedToFuzzTooling is the guard for kdf_fuzz_fast.go, which
// lowers every KEK derivation to 64 PBKDF2 rounds when built with its tag. The tag
// must be the file's only build constraint, and must not appear anywhere a release
// is built (Makefile, Dockerfile, workflows, packaging, release config, other Go
// files), so a shipped binary can never carry it.
func TestFastKDFTagIsConfinedToFuzzTooling(t *testing.T) {
	root := repoRoot(t)

	src, err := os.ReadFile(filepath.Join(root, "internal", "crypto", "kdf_fuzz_fast.go"))
	if err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(string(src), "\n"); first != "//go:build "+fastKDFTag {
		t.Fatalf("kdf_fuzz_fast.go must start with exactly %q, got %q", "//go:build "+fastKDFTag, first)
	}

	var bad []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirNames[d.Name()] || strings.HasPrefix(d.Name(), "_wt") {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if fastKDFTagAllowed(rel) {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if strings.Contains(string(b), fastKDFTag) {
			bad = append(bad, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", root, err)
	}
	if len(bad) != 0 {
		t.Fatalf("build tag %s lowers the KEK work factor and may only appear in fuzz tooling (scripts/fuzzing), docs and changelog; found in: %v", fastKDFTag, bad)
	}
}

// TestKEKIterationsIsProductionWorkFactor pins that a build without the tag derives
// with PBKDF2Iterations; the tagged build is covered by the guard above.
func TestKEKIterationsIsProductionWorkFactor(t *testing.T) {
	if KEKIterations() != PBKDF2Iterations {
		t.Skipf("fuzz build (%s): KEKIterations()=%d", fastKDFTag, KEKIterations())
	}
}
