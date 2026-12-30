package nuclei

import (
	"os/exec"
	"testing"
)

// TestScanNucleiCaseMatrix runs tests/scan-nuclei-test.sh: scan-nuclei.sh under
// fake docker, nuclei, curl, timeout and flock, one case per way a scan can
// end (zero findings, findings, control missing, no templates, crash,
// timeout, error share, mostly 401, token expired mid-run, token in nuclei's
// output, an unreadable stage file, an abort after the pass B runs, spec
// unreachable), plus the cases where a value a template extracted from a viewer
// response must stay out of every file under results/. Each failure case must exit 1, alert, keep its
// files under results/failed/ and publish no SARIF nor call create-issues.sh.
// The zero-findings case also logs the argv of every process the script
// starts and fails if a login password or the token appears in one.
// It does not run the real nuclei or a real target: that is the manual run in
// docs/DAST.md ("Running a scan manually"). The control-server.py checks are
// skipped by the script when python3 is missing.
func TestScanNucleiCaseMatrix(t *testing.T) {
	for _, tool := range []string{"bash", "jq", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	out, err := exec.Command("bash", "tests/scan-nuclei-test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("tests/scan-nuclei-test.sh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
