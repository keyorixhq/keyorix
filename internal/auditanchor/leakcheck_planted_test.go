package auditanchor

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const envPlantLeak = "KX_LEAKCHECK_PLANT"

// plantedLeakSentinel is the function name the planted goroutine runs in, so the
// child's report can be matched on it.
//
//go:noinline
func plantedLeakSentinel() { <-make(chan struct{}) }

// TestPlantedLeakHelper is the child half of TestLeakcheckCatchesPlantedGoroutine.
// It does nothing unless the parent asked for a plant, so it is a no-op in a
// normal run (including a KX_LEAKCHECK=1 run of the whole package).
func TestPlantedLeakHelper(t *testing.T) {
	if os.Getenv(envPlantLeak) != "1" {
		return
	}
	go plantedLeakSentinel()
}

// runLeakcheckChild re-executes this test binary, running only the helper, with
// the leak check on, and returns its combined output and whether it exited 0.
func runLeakcheckChild(t *testing.T, plant bool) (string, bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run", "^TestPlantedLeakHelper$")
	env := append(os.Environ(), "KX_LEAKCHECK=1", "KX_LEAKCHECK_SETTLE=500ms", envPlantLeak+"=0")
	if plant {
		env = append(env, envPlantLeak+"=1")
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// TestLeakcheckCatchesPlantedGoroutine is the red proof for this package's
// leakcheck wiring (LEAK-ROLLOUT-1): a goroutine started by a test and never
// stopped fails the run, and the same child without the plant passes. If
// TestMain stops calling leakcheck, the first assertion fails.
func TestLeakcheckCatchesPlantedGoroutine(t *testing.T) {
	out, ok := runLeakcheckChild(t, true)
	if ok {
		t.Fatalf("a planted leaked goroutine did not fail the child run:\n%s", out)
	}
	if !strings.Contains(out, "plantedLeakSentinel") {
		t.Fatalf("the leak report does not name the planted goroutine:\n%s", out)
	}
	if out, ok := runLeakcheckChild(t, false); !ok {
		t.Fatalf("the child run without a plant must pass:\n%s", out)
	}
}
