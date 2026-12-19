package sast2fuzz

import (
	"flag"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/golden from the current output")

var sarifFixtures = []string{"testdata/sarif/gosec.sarif", "testdata/sarif/codeql.sarif", "testdata/sarif/semgrep.sarif"}

// toolEnv keeps the parent workspace and the machine's GOFLAGS (-trimpath,
// -mod=...) out of the go commands run against the synthetic module.
var toolEnv = append(os.Environ(), "GOWORK=off", "GOFLAGS=")

// synthRoot copies testdata/synth into a temp dir, dropping the .tmpl suffix
// that keeps the go tool and the repo's scanners (gosec, Semgrep, CodeQL) from
// treating the deliberately sink-shaped fixture sources as repository code.
func synthRoot(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir("testdata/synth", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel("testdata/synth", p)
		rel = strings.TrimSuffix(rel, ".tmpl")
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func loadFixtures(t *testing.T, root string) []Alert {
	t.Helper()
	as, err := LoadSARIF(root, sarifFixtures...)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

// vetCompileOnly type-checks the module under root with go vet. It compiles
// the generated skeletons and never runs them (they are untrusted).
func vetCompileOnly(t *testing.T, root string) {
	t.Helper()
	cmd := exec.Command("go", "vet", "./...")
	cmd.Dir, cmd.Env = root, toolEnv
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go vet on generated skeletons: %v\n%s", err, out)
	}
}

func writeFile(root, rel, content string) error {
	return os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), []byte(content), 0o644)
}

// golden compares files against testdata/golden/<name>/<path>.golden.
func golden(t *testing.T, name string, files map[string][]byte) {
	t.Helper()
	dir := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		for p, b := range files {
			dst := filepath.Join(dir, filepath.FromSlash(p)+".golden")
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	seen := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		seen++
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(strings.TrimSuffix(rel, ".golden"))
		want, _ := os.ReadFile(p)
		got, ok := files[rel]
		switch {
		case !ok:
			t.Errorf("%s: golden file has no generated counterpart", rel)
		case string(got) != string(want):
			t.Errorf("%s differs from golden (rerun with -update and review the diff):\n%s", rel, got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != len(files) {
		t.Errorf("generated %d files, golden has %d (rerun with -update)", len(files), seen)
	}
}
