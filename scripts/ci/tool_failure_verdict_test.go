package ci_test

import (
	"os/exec"
	"testing"
)

// TestGuardScriptsDoNotReadToolFailureAsVerdict runs tool-failure-verdict-test.sh:
// check-growth-guards.sh, airgap-dependency-guard.sh and cgo-dependency-guard.sh
// are run with a stub python3/go/git that crashes, and must answer with a tool
// error (exit 2) instead of their business verdict or, for the cgo guard's
// Dockerfile lint, a silent pass.
func TestGuardScriptsDoNotReadToolFailureAsVerdict(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	out, err := exec.Command("bash", "tool-failure-verdict-test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("tool-failure-verdict-test.sh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
