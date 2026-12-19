package reachcheck

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const plantEnv = "REACHCHECK_PLANTED_HARNESS"

// plantedHarness declares a state it can never reach. It only does anything
// inside the child process started by TestPlantedHarnessFailsThroughRun.
func plantedHarness(t *testing.T) {
	if os.Getenv(plantEnv) == "" {
		t.Skip("runs only as a child of TestPlantedHarnessFailsThroughRun")
	}
	Declare("planted", "state-that-is-never-visited", "state-that-is-visited")
	Reached("state-that-is-visited")
}

func TestPlantedHarness(t *testing.T) { plantedHarness(t) }

// TestPlantedHarnessFailsThroughRun starts this test binary with the planted
// harness and requires that the whole run fails and names the missing state.
func TestPlantedHarnessFailsThroughRun(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestPlantedHarness$")
	cmd.Env = append(os.Environ(), plantEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("run with an unreachable declared state passed:\n%s", out)
	}
	for _, want := range []string{
		"harness=planted state=state-that-is-never-visited count=0",
		"harness=planted state=state-that-is-visited count=1",
		"FAIL declared state never reached by this run — planted: state-that-is-never-visited",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
