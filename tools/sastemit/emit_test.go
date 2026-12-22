package sastemit

import (
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden drafts")

// one tuple per template shape; the ids are fixed so the golden files are stable.
var templateCases = []Tuple{
	{ID: "se00000001", Kind: KindParser, Class: "archive", Func: "Decode", File: "internal/parse/p.go", Line: 8, Reach: true},
	{ID: "se00000002", Kind: KindAlloc, Class: ClassAllocMul, Func: "(Pool).Grow", File: "internal/pool/pool.go", Line: 21, Reach: true},
	{ID: "se00000003", Kind: KindAuthz, Class: ClassAuthzName, Func: "(Core).AuthorizeSecret", File: "internal/core/authz.go", Line: 230, Reach: true},
	{ID: "se00000004", Kind: KindCrypto, Class: "crypto-prim", Func: "Seal", File: "internal/crypto/seal.go", Line: 40, Reach: true},
	{ID: "se00000005", Kind: KindCrypto, Class: "crypto-compare", Func: "Equal", File: "internal/crypto/cmp.go", Line: 12, Reach: true},
	{ID: "se00000006", Kind: KindFormat, Class: "template", Func: "Render", File: "internal/view/view.go", Line: 9, Reach: true},
	{ID: "se00000007", Kind: KindSink, Class: "path", Func: "Open", File: "internal/store/open.go", Line: 33, Reach: true},
	{ID: "se00000008", Kind: KindSink, Class: "exec", Func: "(Provider).Run", File: "internal/crypto/exec.go", Line: 184, Reach: true},
}

func TestGoldenDrafts(t *testing.T) {
	for _, tc := range templateCases {
		t.Run(tc.Class, func(t *testing.T) {
			got, err := Render(tc)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join("testdata", "golden", tc.Class+".go.golden")
			if *update {
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, got, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("%v (run with -update to create it)", err)
			}
			if string(got) != string(want) {
				t.Errorf("draft for %s differs from %s (run with -update, then read the diff)", tc.Class, p)
			}
			for _, must := range []string{"//go:build " + BuildTag, DraftMarker, "f.Skip(", "func " + FuzzName(tc) + "("} {
				if !strings.Contains(string(got), must) {
					t.Errorf("draft lacks %q", must)
				}
			}
		})
	}
}

// TestDraftsCompileUnderTag vets every template in the fixture package with the
// build tag on. The drafts are added through an overlay, so the tree is untouched.
func TestDraftsCompileUnderTag(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("go tool not found: %v", err)
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	fix := filepath.Join(root, "tools", "sastemit", "testdata", "fixture")
	tmp := t.TempDir()
	replace := map[string]string{}
	for _, tc := range templateCases {
		tc.File = "internal/fixture/f.go" // package name of the fixture is the directory name
		src, err := Render(tc)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(tmp, DraftFile(tc))
		if err := os.WriteFile(p, src, 0o600); err != nil {
			t.Fatal(err)
		}
		replace[filepath.Join(fix, DraftFile(tc))] = p
	}
	ov, _ := json.Marshal(map[string]any{"Replace": replace})
	op := filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(op, ov, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(tags string) ([]byte, error) {
		cmd := exec.Command("go", "vet", "-tags", tags, "-overlay", op, "./tools/sastemit/testdata/fixture")
		cmd.Dir = root
		return cmd.CombinedOutput()
	}
	if out, err := run(BuildTag); err != nil {
		t.Fatalf("drafts do not compile under -tags %s: %v\n%s", BuildTag, err, out)
	}
	// Without the tag the drafts are not part of the package: a vet naming an
	// identifier only they declare cannot be checked here, so assert the tag line instead.
	for _, p := range replace {
		b, _ := os.ReadFile(p)
		if !strings.HasPrefix(string(b), "//go:build "+BuildTag+"\n") {
			t.Errorf("%s does not start with the build constraint", p)
		}
	}
}

func TestCheckOut(t *testing.T) {
	root := t.TempDir()
	for out, ok := range map[string]bool{
		".scratch/sast-emit":           true,
		"tmp/_drafts":                  true,
		"internal/foo":                 false,
		".":                            false,
		"..":                           false,
		"scripts/fuzzing/.x":           false,
		"scripts/fuzzing/targets.d":    false,
		filepath.Join(root, ".s", "d"): true,
		filepath.Join(filepath.Dir(root), "elsewhere", ".s"): false,
	} {
		_, err := CheckOut(root, out)
		if (err == nil) != ok {
			t.Errorf("CheckOut(%q): err=%v, want ok=%v", out, err, ok)
		}
	}
}

func TestEmitOverwritesOnlyDrafts(t *testing.T) {
	root := t.TempDir()
	out := ".scratch/d"
	dir := filepath.Join(root, out)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	a, b := templateCases[0], templateCases[1]
	if err := os.WriteFile(filepath.Join(dir, DraftFile(a)), []byte("package x // hand written\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, err := Emit(root, out, []Tuple{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(rows[1], "skipped:exists-not-draft") || !strings.HasSuffix(rows[2], "emitted") {
		t.Fatalf("manifest rows = %q", rows)
	}
	kept, _ := os.ReadFile(filepath.Join(dir, DraftFile(a)))
	if string(kept) != "package x // hand written\n" {
		t.Errorf("a file that is not a draft was overwritten")
	}
	// a second run rewrites its own draft
	if rows, err = Emit(root, out, []Tuple{b}); err != nil || !strings.HasSuffix(rows[1], "emitted") {
		t.Fatalf("second run: %v %q", err, rows)
	}
	m, _ := os.ReadFile(filepath.Join(dir, "MANIFEST.tsv"))
	if !strings.HasPrefix(string(m), ManifestHeader+"\n") {
		t.Errorf("manifest = %q", m)
	}
}

func TestEmitRefusesWiringAndForeignManifest(t *testing.T) {
	root := t.TempDir()
	if _, err := Emit(root, "scripts/fuzzing/.d", templateCases[:1]); err == nil {
		t.Errorf("an -out under scripts/fuzzing must be refused")
	}
	if _, err := Emit(root, "pkg", templateCases[:1]); err == nil {
		t.Errorf("an -out the go tool compiles must be refused")
	}
	dir := filepath.Join(root, ".s")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.tsv"), []byte("something else\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Emit(root, ".s", templateCases[:1]); err == nil {
		t.Errorf("a MANIFEST.tsv that is not ours must not be overwritten")
	}
}

func TestEveryKindHasATemplate(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range templateCases {
		seen[tc.Kind] = true
	}
	for _, k := range Kinds {
		if !seen[k] {
			t.Errorf("kind %s has no golden case", k)
		}
	}
	for class, kind := range kindOf {
		if _, err := Render(Tuple{ID: "se0", Kind: kind, Class: class, Func: "F", File: "a/b.go", Line: 1}); err != nil {
			t.Errorf("class %s (kind %s): %v", class, kind, err)
		}
	}
}
