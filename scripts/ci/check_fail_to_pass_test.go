package ci_test

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Runs scripts/ci/check_fail_to_pass_unittest.py, the unit tests of
// scripts/ci/check-fail-to-pass.py (FAIL-TO-PASS-1): on a throwaway git repo it
// checks that a new test which fails without the fix is "red", one that passes
// without it is GREEN-ON-BASE, a test that needs a symbol only the fix adds is
// compile-fail (unverifiable), and that report-only mode exits 0 while
// KEYORIX_FAIL_TO_PASS_ENFORCE=1 exits 1 on a finding. The script is
// report-only; nothing here changes which tests CI runs.
func TestCheckFailToPassUnit(t *testing.T) {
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
	cmd := exec.Command("python3", "scripts/ci/check_fail_to_pass_unittest.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("check_fail_to_pass_unittest.py: %v\n%s", err, out)
	}
}
