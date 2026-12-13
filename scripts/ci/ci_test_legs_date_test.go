package ci_test

import (
	"os/exec"
	"testing"
)

// TestCITestLegsDateScript runs ci-test-legs-date-test.sh: date_epoch_utc and
// the two exclusion freshness checks in scripts/ci-test-legs.sh must give the
// same answers under GNU date (-d) and BSD date (-j -f, which rejects -d with
// "illegal option"). The script runs the host's own date and two shims, one per
// flavour, so a Linux run also covers the macOS branch; the shim runs are
// skipped by the script itself when python3 is missing.
func TestCITestLegsDateScript(t *testing.T) {
	for _, tool := range []string{"bash", "date"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	out, err := exec.Command("bash", "ci-test-legs-date-test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("ci-test-legs-date-test.sh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
