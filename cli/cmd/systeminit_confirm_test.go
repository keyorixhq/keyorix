package cmd

// system init: the first admin's password typed at the hidden prompt is asked twice on a
// terminal (CLI-CONFIRM-PROMPTS-1). A typo would lock the first admin out of a fresh server.

import (
	"strings"
	"testing"
)

func TestSystemInit_AdminPasswordPromptMismatchSendsNothing(t *testing.T) {
	resetSystemInitFlags()
	defer resetSystemInitFlags()
	srv, hits := hitCounter(t)
	systemInitServer = srv.URL
	clearEnv(t, "KEYORIX_ADMIN_PASSWORD", "KEYORIX_ADMIN_PASSWORD_FILE")
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN", "bootstrap-tok")
	reads := scriptedTerminal(t, "first-typo-1", "first-typo-2")

	var err error
	captureStderr(t, func() { err = runSystemInit(systemInitCmd, nil) })
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("err = %v, want a mismatch error", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("API called %d times after a mismatched admin password, want 0", n)
	}
	if *reads != 2 {
		t.Errorf("no-echo reads = %d, want 2", *reads)
	}
}

func TestSystemInit_AdminPasswordPromptMatchBootstraps(t *testing.T) {
	resetSystemInitFlags()
	defer resetSystemInitFlags()
	srv, hits := hitCounter(t)
	systemInitServer = srv.URL
	clearEnv(t, "KEYORIX_ADMIN_PASSWORD", "KEYORIX_ADMIN_PASSWORD_FILE")
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN", "bootstrap-tok")
	scriptedTerminal(t, "same-pass-9", "same-pass-9")

	captureStderr(t, func() {
		if err := runSystemInit(systemInitCmd, nil); err != nil {
			t.Fatalf("runSystemInit: %v", err)
		}
	})
	if n := hits.Load(); n != 1 {
		t.Fatalf("API called %d times, want 1", n)
	}
}

func TestSystemInit_AdminPasswordEnvIsNeverPromptedTwice(t *testing.T) {
	resetSystemInitFlags()
	defer resetSystemInitFlags()
	t.Setenv("KEYORIX_ADMIN_PASSWORD", "envpass456")
	reads := scriptedTerminal(t)

	got, err := resolveSystemInitAdminPassword(systemInitCmd)
	if err != nil || got != "envpass456" {
		t.Fatalf("got %q, %v", got, err)
	}
	if *reads != 0 {
		t.Fatalf("env password triggered %d prompts", *reads)
	}
}

func TestSystemInit_AdminPasswordEmptyAtPromptIsRefused(t *testing.T) {
	resetSystemInitFlags()
	defer resetSystemInitFlags()
	clearEnv(t, "KEYORIX_ADMIN_PASSWORD", "KEYORIX_ADMIN_PASSWORD_FILE")
	reads := scriptedTerminal(t, "", "")

	var err error
	captureStderr(t, func() { _, err = resolveSystemInitAdminPassword(systemInitCmd) })
	if err == nil || !strings.Contains(err.Error(), "admin password is required") {
		t.Fatalf("err = %v, want the admin-password-required refusal", err)
	}
	if *reads != 1 {
		t.Errorf("no-echo reads = %d, want 1 (no confirmation of an empty value)", *reads)
	}
}
