package ci_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// leg-cost.py turns recorded per-package CI seconds into an estimated cost per
// leg (CI-ROOT4-TIMEOUT-1: root-4 hit the 1800 s per-binary -timeout while its
// biggest package sat at 1322 s). It is report-only; these cases pin that the
// estimate reads the real leg table and real recorded timings, names the
// package that decides a timeout, and reports a move the way a ci.yml rebalance
// would use it.

func runLegCost(t *testing.T, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("scripts", "ci", "leg"+"-cost.py")
	cmd := exec.Command("python3", append([]string{script}, args...)...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestLegCost_RealLegAndTimings(t *testing.T) {
	out, err := runLegCost(t)
	if err != nil {
		t.Fatalf("leg-cost: %v\n%s", err, out)
	}
	for _, want := range []string{"root-4: ", "longest github.com/keyorixhq/keyorix/internal/tamperbind 1322s", "OVER HALF THE TIMEOUT: github.com/keyorixhq/keyorix/scripts/ci "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestLegCost_MoveSplitsTheLeg(t *testing.T) {
	out, err := runLegCost(t, "--move", "internal/tamperbind", "scripts/ci")
	if err != nil {
		t.Fatalf("leg-cost: %v\n%s", err, out)
	}
	for _, want := range []string{"root-4 without 2 moved: ", "root-4-heavy (moved): 2 packages"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestLegCost_UnreadableInputIsAnError(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.tsv")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runLegCost(t, "--timings", empty); err == nil {
		t.Errorf("an empty timings file must fail, got success:\n%s", out)
	}
	if out, err := runLegCost(t, "--timings", filepath.Join(t.TempDir(), "absent.tsv")); err == nil {
		t.Errorf("a missing timings file must fail, got success:\n%s", out)
	}
}
