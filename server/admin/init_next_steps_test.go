package admin

// init_next_steps_test.go: FIRST-RUN-1. The "next steps" `admin init` prints are the only
// instructions a first-time user is sure to read, so they must list the commands in an order
// that works (keys, then schema, then validate) and must not leave out the recovery key.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrintInitNextSteps_OrderAndRecoveryKey(t *testing.T) {
	for _, rk := range []recoveryKeyStep{recoveryKeyNotRun, recoveryKeyNoTerminal} {
		checkInitNextSteps(t, rk)
	}
}

// A key init stored, or found, is not a next step.
func TestPrintInitNextSteps_NoRotateStepOnceAKeyExists(t *testing.T) {
	for _, rk := range []recoveryKeyStep{recoveryKeyStored, recoveryKeyExists} {
		out, err := captureStdout(t, func() error { printInitNextSteps(rk); return nil })
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "admin recovery-key rotate") {
			t.Fatalf("step %d: next steps still name rotate:\n%s", rk, out)
		}
	}
}

func checkInitNextSteps(t *testing.T, rk recoveryKeyStep) {
	t.Helper()
	out, err := captureStdout(t, func() error { printInitNextSteps(rk); return nil })
	if err != nil {
		t.Fatal(err)
	}
	var last int
	for _, cmd := range []string{
		"admin encryption init",
		"admin migrate",
		"admin validate --posture",
		"admin recovery-key rotate",
	} {
		i := strings.Index(out, cmd)
		if i < 0 {
			t.Fatalf("next steps do not mention %q:\n%s", cmd, out)
		}
		if i < last {
			t.Fatalf("%q is listed out of order:\n%s", cmd, out)
		}
		last = i
	}
	// When init did not create the recovery key, the text must say
	// recover-admin is unusable until the key exists.
	if !strings.Contains(out, "'admin recover-admin' cannot be used until then") {
		t.Fatalf("next steps do not say recover-admin is unusable before the recovery key exists:\n%s", out)
	}
}

// The step-4 line names rotate's own no-terminal refusal and, in a container,
// the path rule refuseContainerLocalDestination enforces: a relative path is
// what that rule refuses, and the example the hint gives is absolute.
func TestRecoveryKeyNextStep_MatchesRotateRefusals(t *testing.T) {
	assert.Contains(t, recoveryKeyNextStep(false), recoveryKeyNoTerminalHint)
	assert.Contains(t, recoveryKeyNextStep(true), containerRecoveryKeyFileHint)
	assert.Contains(t, containerRecoveryKeyFileHint, "--recovery-key-file /recovery/")
	setInContainer(t, true)
	err := refuseContainerLocalDestination("relative-sheet.txt", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is relative")
}
