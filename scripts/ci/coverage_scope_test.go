package ci_test

import (
	"os/exec"
	"testing"
)

// TestCoverageScopeScript runs coverage-scope-test.sh, the calibration of
// coverage-scope.sh (COV-SCOPE-1): the split puts every block of a shipped
// package in the shipped half and never lets tooling in, a broken shipped list
// exits 2, and on the real tree the shipped list holds the server and the
// storage layer but not the CI scripts, the fuzz tooling or a test fake. The
// coverage floor reads that split, so a regression here would let the floor
// pass (or fail) for the wrong reason.
func TestCoverageScopeScript(t *testing.T) {
	for _, tool := range []string{"bash", "awk", "sed", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	out, err := exec.Command("bash", "coverage-scope-test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("coverage-scope-test.sh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
