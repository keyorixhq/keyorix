package ci_test

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Runs scripts/ci/stale_values_unittest.py, the unit tests of
// scripts/ci/stale-values.py (STALE-VALUES-1): a throwaway git repo per case
// where a ceiling bump leaves a stale copy (flagged), the same bump with every
// copy updated (not flagged) and a coincidental number in an unrelated doc
// (not flagged). The script is report-only; nothing here gates a PR.
func TestStaleValuesUnit(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "scripts/ci/stale_values_unittest.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stale_values_unittest.py: %v\n%s", err, out)
	}
}
