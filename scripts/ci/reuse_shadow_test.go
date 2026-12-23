package ci_test

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Runs scripts/ci/reuse_shadow_unittest.py, the tests of the CI-REUSE-SHADOW-1
// shadow decision (scripts/ci/reuse-shadow.py) and its evidence report
// (scripts/ci/reuse-shadow-report.sh): the decision on two real merge_group
// runs and on disjoint, overlapping, global-input and 300-file inputs; collect
// replaying the real lookups through a fake gh, exiting 0 and refusing reuse
// on every API failure; the report's counts and its exit status on a dangerous
// record. The shadow job only records; nothing here changes what CI runs.
func TestReuseShadowUnit(t *testing.T) {
	for _, tool := range []string{"python3", "bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH", tool)
		}
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "scripts/ci/reuse_shadow_unittest.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reuse_shadow_unittest.py: %v\n%s", err, out)
	}
}
