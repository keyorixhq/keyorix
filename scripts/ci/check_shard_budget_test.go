package ci_test

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Runs scripts/ci/check-shard-budget.py (SHARD-BUDGET-1) on the repo's weights
// file: for every package in scripts/ci/shard-calibration.tsv the heaviest shard's
// predicted wall time must stay under margin x the per-binary timeout. It would
// have failed on the 2026-12-31 weights regeneration that caused 19 server/admin
// timeouts in the merge queue.
func TestShardBudget(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "scripts/ci/check-shard-budget.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("check-shard-budget.py: %v\n%s", err, out)
	}
}
