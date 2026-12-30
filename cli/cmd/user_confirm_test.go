package cmd

// user create: the initial password typed at the hidden prompt is asked twice on a terminal
// (CLI-CONFIRM-PROMPTS-1).

import (
	"strings"
	"testing"
)

func TestUserCreate_InitialPasswordPromptMismatchSendsNothing(t *testing.T) {
	srv, hits := hitCounter(t)
	setUserCreds(t, srv)
	clearEnv(t, "KEYORIX_INITIAL_PASSWORD", "KEYORIX_INITIAL_PASSWORD_FILE")
	userCreateUsername, userCreateEmail, userCreatePassword = "newuser", "newuser@example.com", ""
	userCreateSetupLink, userCreateOneTimePassword = false, false
	defer func() { userCreateUsername, userCreateEmail = "", "" }()
	reads := scriptedTerminal(t, "initial-pass-1", "initial-pass-2")

	var err error
	captureStderr(t, func() { err = runUserCreate(userCreateCmd, nil) })
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("err = %v, want a mismatch error", err)
	}
	if strings.Contains(err.Error(), "failed to read") {
		t.Errorf("err = %q: a mismatch is not a read failure", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("API called %d times after a mismatched initial password, want 0", n)
	}
	if *reads != 2 {
		t.Errorf("no-echo reads = %d, want 2", *reads)
	}
}

func TestUserCreate_InitialPasswordEnvIsNeverPromptedTwice(t *testing.T) {
	t.Setenv("KEYORIX_INITIAL_PASSWORD", "envpass-initial-1")
	userCreatePassword = ""
	reads := scriptedTerminal(t)

	got, err := resolveInitialPassword(userCreateCmd)
	if err != nil || got != "envpass-initial-1" {
		t.Fatalf("got %q, %v", got, err)
	}
	if *reads != 0 {
		t.Fatalf("env password triggered %d prompts", *reads)
	}
}

// The --password warning is the shared warnInsecureFlag text, not an inline copy, and
// never carries the value.
func TestUserCreate_PasswordFlagWarningIsTheSharedHelperText(t *testing.T) {
	clearEnv(t, "KEYORIX_INITIAL_PASSWORD", "KEYORIX_INITIAL_PASSWORD_FILE")
	const secret = "flag-initial-secret-1"
	f := userCreateCmd.Flags().Lookup("password")
	if err := userCreateCmd.Flags().Set("password", secret); err != nil {
		t.Fatalf("set --password: %v", err)
	}
	t.Cleanup(func() {
		userCreatePassword = ""
		f.Changed = false
		userCreateCmd.SetErr(nil)
	})

	var want strings.Builder
	userCreateCmd.SetErr(&want)
	warnInsecureFlag(userCreateCmd, "password", userCreatePasswordAdvice)
	if want.Len() == 0 {
		t.Fatal("helper printed nothing for a changed --password flag")
	}

	var got strings.Builder
	userCreateCmd.SetErr(&got)
	pw, err := resolveInitialPassword(userCreateCmd)
	if err != nil || pw != secret {
		t.Fatalf("resolveInitialPassword = %q, %v; the flag value must still be used", pw, err)
	}
	if got.String() != want.String() {
		t.Fatalf("warning = %q, want the warnInsecureFlag text %q", got.String(), want.String())
	}
	if strings.Contains(got.String(), secret) {
		t.Fatalf("warning leaks the flag value: %q", got.String())
	}
}

func TestUserCreate_InitialPasswordPipedStdinIsReadOnce(t *testing.T) {
	clearEnv(t, "KEYORIX_INITIAL_PASSWORD", "KEYORIX_INITIAL_PASSWORD_FILE")
	userCreatePassword = ""
	pipeStdin(t, "piped-initial-1\nnot-a-confirmation\n")
	origIs := stdinIsTerminal
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = origIs })

	var got string
	var err error
	out := captureStderr(t, func() { got, err = resolveInitialPassword(userCreateCmd) })
	if err != nil || got != "piped-initial-1" {
		t.Fatalf("got %q, %v", got, err)
	}
	if strings.Contains(out, "Confirm") {
		t.Fatalf("a piped stdin was asked to confirm: %q", out)
	}
}

func TestUserCreate_EmptyInitialPasswordAskedOnce(t *testing.T) {
	srv, hits := hitCounter(t)
	setUserCreds(t, srv)
	clearEnv(t, "KEYORIX_INITIAL_PASSWORD", "KEYORIX_INITIAL_PASSWORD_FILE")
	userCreateUsername, userCreateEmail, userCreatePassword = "newuser", "newuser@example.com", ""
	userCreateSetupLink, userCreateOneTimePassword = false, false
	defer func() { userCreateUsername, userCreateEmail = "", "" }()
	reads := scriptedTerminal(t, "", "")

	var err error
	captureStderr(t, func() { err = runUserCreate(userCreateCmd, nil) })
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("err = %v, want the password-required refusal", err)
	}
	if *reads != 1 {
		t.Errorf("no-echo reads = %d, want 1 (no confirmation of an empty password)", *reads)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("API called %d times for an empty password, want 0", n)
	}
}
