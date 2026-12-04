package ci_test

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Runs scripts/ci/test_quick_shard_unittest.py, the tests of the --shard
// selector in scripts/ci-test-quick.py (CI-QUICK-SPLIT-1): test-quick-root
// runs as matrix legs, and the shards of every selection must be disjoint
// and add up to exactly the unsharded selection, checked on the repo's real
// `go list` graph, the FULL fallback, the last 10 merged PRs' file lists and
// the internal/storage/store (1800 s clock) case.
func TestQuickTierShardsPartitionTheSelection(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "scripts/ci/test_quick_shard_unittest.py")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("test_quick_shard_unittest.py: %v\n%s", err, out)
	}
}
