package ci_test

import (
	"os/exec"
	"testing"
)

// TestGuardExpiryReportScript runs guard-expiry-report-test.sh: the nightly
// expiry report must keep its exit table (0 nothing due, 1 due, 2 expired, 3 the
// check itself failed or invalid input) when a failed go test coincides with an
// expired row, and when --today or a row's added date is not a real calendar
// day. The script runs it in a fixture tree with a stub go, so it needs only
// bash and python3.
func TestGuardExpiryReportScript(t *testing.T) {
	for _, tool := range []string{"bash", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	out, err := exec.Command("bash", "guard-expiry-report-test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("guard-expiry-report-test.sh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
