package cmd

// secret create/update/rotate: a value typed at the hidden prompt is asked twice on a
// terminal (CLI-CONFIRM-PROMPTS-1); a value from --value, --from-file or a pipe is not.

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestSecretRotate_PromptMismatchSendsNothing(t *testing.T) {
	srv, hits := hitCounter(t)
	setPATCreds(t, srv)
	rotateID, rotateValue = 1, ""
	defer func() { rotateID = 0 }()
	reads := scriptedTerminal(t, "new-value-1", "new-value-2")

	cmd := &cobra.Command{}
	cmd.Flags().StringVar(&rotateValue, "value", "", "")
	var err error
	captureStderr(t, func() { err = runSecretRotate(cmd, nil) })
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("err = %v, want a mismatch error", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("API called %d times after a mismatched secret value, want 0", n)
	}
	if *reads != 2 {
		t.Errorf("no-echo reads = %d, want 2", *reads)
	}
}

func TestSecretRotate_ValueFlagIsNeverPromptedTwice(t *testing.T) {
	srv, hits := hitCounter(t)
	setPATCreds(t, srv)
	rotateID = 1
	defer func() { rotateID, rotateValue = 0, "" }()
	reads := scriptedTerminal(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringVar(&rotateValue, "value", "", "")
	_ = cmd.Flags().Set("value", "from-flag")
	captureStderr(t, func() { _ = runSecretRotate(cmd, nil) })
	if *reads != 0 {
		t.Fatalf("--value triggered %d prompts", *reads)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("API called %d times, want 1", n)
	}
}

func TestSecretCreateInteractive_PromptMismatchAndEmpty(t *testing.T) {
	secretCreateInteractive = true
	defer func() { secretCreateInteractive = false }()

	reads := scriptedTerminal(t, "value-a", "value-b")
	var err error
	captureStderr(t, func() { _, err = resolveSecretCreateValue() })
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatch: err = %v", err)
	}
	if *reads != 2 {
		t.Errorf("mismatch: reads = %d, want 2", *reads)
	}

	reads = scriptedTerminal(t, "", "")
	captureStderr(t, func() { _, err = resolveSecretCreateValue() })
	if err == nil || !strings.Contains(err.Error(), "secret value is required") {
		t.Fatalf("empty: err = %v, want the value-required refusal", err)
	}
	if *reads != 1 {
		t.Errorf("empty: reads = %d, want 1 (no confirmation of an empty value)", *reads)
	}

	scriptedTerminal(t, "value-a", "value-a")
	var got []byte
	captureStderr(t, func() { got, err = resolveSecretCreateValue() })
	if err != nil || string(got) != "value-a" {
		t.Fatalf("match: got %q, %v", got, err)
	}
}
