package ci_test

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Runs scripts/ci/stress_changed_tests_unittest.py, the unit tests of
// scripts/ci/stress-changed-tests.py (STRESS-CHANGED-1): an edited test selects
// only its own function, a new test file selects every test in it, a non-test
// change selects nothing. The script is report-only; nothing here gates a PR.
func TestStressChangedTestsUnit(t *testing.T) {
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
	cmd := exec.Command("python3", "scripts/ci/stress_changed_tests_unittest.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stress_changed_tests_unittest.py: %v\n%s", err, out)
	}
}
