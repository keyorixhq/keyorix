package ci_test

import (
	"os/exec"
	"testing"
)

// TestQueueTipSelfTest runs `queue-tip.sh --self-test`, the offline tests of
// the queue-tip check (.github/workflows/queue-tip.yml): merge-queue response
// parsing (queue order kept, the PR under test dropped, an error/null/malformed
// response refused instead of read as an empty queue), the one-line
// "FAIL: <reason>" verdict and its exit code, input validation, the
// static-guard name rule, the TestSelectAffected_* selection and that every
// QT_GUARDS package exists. It does not merge or build anything.
func TestQueueTipSelfTest(t *testing.T) {
	for _, tool := range []string{"bash", "git", "go", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	out, err := exec.Command("bash", "queue-tip.sh", "--self-test").CombinedOutput()
	if err != nil {
		t.Fatalf("queue-tip.sh --self-test: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
