package ci_test

import (
	"os/exec"
	"testing"
)

// TestRunEnforceGuardsSelfTest runs run-enforce-guards.sh --self-test: the
// selection of the report-only guards a change touches (guard-like test file or
// rollout row, cli/ as its own module, a deleted row or plain test file selects
// nothing) and the report/block exit codes when a planned test did not run.
func TestRunEnforceGuardsSelfTest(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	out, err := exec.Command("bash", "run-enforce-guards.sh", "--self-test").CombinedOutput()
	if err != nil {
		t.Fatalf("run-enforce-guards.sh --self-test: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
