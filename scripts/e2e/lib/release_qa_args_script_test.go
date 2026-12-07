package lib

import (
	"os/exec"
	"testing"
)

// TestReleaseQAArgsScript runs release-qa-args_test.sh (#5166): scenario1.sh and
// scenario23_sqlite.sh must resolve relative server/cli binary paths and detect
// `admin init --dev` from a long help text.
func TestReleaseQAArgsScript(t *testing.T) {
	out, err := exec.Command("bash", "release-qa-args_test.sh").CombinedOutput() // #nosec G204 -- fixed in-repo script
	if err != nil {
		t.Fatalf("release-qa-args_test.sh failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
