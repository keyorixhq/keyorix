package release_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestReleaseNumbersCatchPre6452UpgradingText plants the section 7 lines of docs/UPGRADING.md as they
// read before #6452 (schema epoch 17 and DEK rotation protocol 4, while the code said 21 and 5) into a
// copy of this tree and requires check-release-numbers.sh to fail on both numbers.
func TestReleaseNumbersCatchPre6452UpgradingText(t *testing.T) {
	repo := filepath.Join("..", "..")
	root := t.TempDir()
	for _, p := range []string{
		"Makefile", "SECURITY.md",
		"internal/storage/factory_schema_epoch.go", "internal/encryption/rotation_protocol.go",
		"docs/operator/upgrade-rollback.md", "docs/releases/RELEASE-CHECKLIST.md",
	} {
		copyFile(t, filepath.Join(repo, p), filepath.Join(root, p))
	}
	for _, glob := range []string{"docs/adr-101-*.md", "docs/adr-073-*.md"} {
		m, err := filepath.Glob(filepath.Join(repo, glob))
		if err != nil || len(m) == 0 {
			t.Fatalf("no file for %s: %v", glob, err)
		}
		copyFile(t, m[0], filepath.Join(root, "docs", filepath.Base(m[0])))
	}
	old, err := os.ReadFile(filepath.Join("testdata", "upgrading-section7-before-6452.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "UPGRADING.md"), old, 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("bash", numbersScript, "--root", root).CombinedOutput()
	if err == nil {
		t.Fatalf("check-release-numbers.sh passed on the pre-#6452 UPGRADING.md text:\n%s", out)
	}
	for _, want := range []string{"section 7 says main is at schema epoch 17", "section 7 says DEK rotation protocol 4"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
