package reachcheck

import (
	"bytes"
	"strings"
	"testing"
)

// Planted: a harness that declares a state its inputs never reach.
func TestPlantedUnreachedStateFailsTheRun(t *testing.T) {
	r := NewRegistry()
	r.Declare("revoke-harness", "revoke-before-read", "read-after-revoke")
	r.Reached("read-after-revoke")
	r.Reached("read-after-revoke")
	var out bytes.Buffer
	if code := r.Finish(&out, 0, true); code != 1 {
		t.Fatalf("exit code = %d, want 1; output:\n%s", code, out.String())
	}
	for _, want := range []string{
		"harness=revoke-harness state=read-after-revoke count=2",
		"harness=revoke-harness state=revoke-before-read count=0",
		"FAIL declared state never reached by this run — revoke-harness: revoke-before-read",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestReachedStatesPassAndAreCounted(t *testing.T) {
	r := NewRegistry()
	r.Declare("h", "a")
	r.Reached("a")
	r.Reached("extra")
	var out bytes.Buffer
	if code := r.Finish(&out, 0, true); code != 0 {
		t.Fatalf("exit code = %d, output:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "harness=- state=extra count=1") {
		t.Errorf("undeclared state missing from the report:\n%s", out.String())
	}
}

func TestFailedRunKeepsItsCodeAndNonEnforcingRunNeverFails(t *testing.T) {
	r := NewRegistry()
	r.Declare("h", "never")
	var out bytes.Buffer
	if code := r.Finish(&out, 2, true); code != 2 {
		t.Fatalf("code = %d, want the run's own 2", code)
	}
	if code := r.Finish(&out, 0, false); code != 0 {
		t.Fatalf("non-enforcing run failed with %d", code)
	}
}

func TestHarnessThatNeverDeclaredIsNotChecked(t *testing.T) {
	r := NewRegistry()
	var out bytes.Buffer
	if code := r.Finish(&out, 0, true); code != 0 {
		t.Fatalf("code = %d", code)
	}
}
