package solewriter

import (
	"os"
	"os/exec"
	"testing"
)

// REVFIX-5275-1: the heap guard in TestMain must not run in a fuzz coordinator
// or worker. The fuzz engine's own buffers pass runawayHeapLimit at once, so an
// armed guard killed every `go test -fuzz=FuzzClassifyStatement` run within
// milliseconds and wrote a false crash reproducer. This test fuzzes the target
// for a short while through the test binary itself and expects a clean exit.
func TestRunawayGuard_LetsFuzzingRun(t *testing.T) {
	if testing.Short() {
		t.Skip("fuzzes for a few seconds")
	}
	if os.Getenv("SOLEWRITER_GUARD_FUZZ_CHILD") != "" {
		t.Skip("already inside the fuzzing child")
	}
	cmd := exec.Command(os.Args[0],
		"-test.run=^$",
		"-test.fuzz=^FuzzClassifyStatement$",
		"-test.fuzztime=3s",
		"-test.parallel=2",
		"-test.fuzzcachedir="+t.TempDir(),
	)
	// A temporary directory, so a crash reproducer never lands in testdata/.
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "SOLEWRITER_GUARD_FUZZ_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fuzzing FuzzClassifyStatement through the test binary failed: %v\n%s", err, out)
	}
}
