// Package fipsrerun runs one test of the current test binary again in a child
// process with Go's FIPS 140-3 mode on. GODEBUG=fips140 is read once at process
// start, so a test cannot switch it on for itself, and no CI job runs the suite
// in FIPS mode; a test that must hold in both modes runs its body in-process
// (default mode in CI) and calls Run from a sibling test for FIPS mode.
package fipsrerun

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run re-executes the test binary with -test.run '^name$' under
// GODEBUG=fips140=<mode> ("on" or "only") and fails t unless the child ran that
// test, passed, and logged fips140.Enabled=true. The named test must call
// LogMode so the last condition can be checked: a child that silently ran
// without FIPS mode would otherwise pass for the wrong reason.
func Run(t *testing.T, name, mode string) {
	t.Helper()
	godebug := "fips140=" + mode
	if cur := os.Getenv("GODEBUG"); cur != "" {
		godebug = cur + "," + godebug
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^"+name+"$", "-test.v", "-test.count=1") // #nosec G204 G702 -- re-runs this test binary itself // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- os.Args[0] is this test binary; name is the caller's own test name, never external input
	cmd.Env = append(os.Environ(), "GODEBUG="+godebug)
	out, err := cmd.CombinedOutput()
	s := string(out)
	switch {
	case err != nil:
		t.Fatalf("%s under GODEBUG=%s failed: %v\n%s", name, godebug, err, s)
	case !strings.Contains(s, "--- PASS: "+name):
		t.Fatalf("%s under GODEBUG=%s did not run or did not pass:\n%s", name, godebug, s)
	case !strings.Contains(s, "fips140.Enabled=true"):
		t.Fatalf("%s under GODEBUG=%s did not run in FIPS mode:\n%s", name, godebug, s)
	}
}

// LogMode logs whether FIPS 140-3 mode is on, in the form Run looks for.
func LogMode(t *testing.T) {
	t.Helper()
	t.Logf("fips140.Enabled=%v", fips140.Enabled())
}
