package cmd

// #4943: `keyorix login --help` said "With no terminal and neither variable set, login
// stops with an error", but a password piped on stdin (`keyorix login ... < file`, which
// docs/demo/GOLDEN-PATH.md step 2 uses) is read and works. The behaviour is wanted; the
// help text was wrong. These tests pin both halves: the sentence, and the stdin path it
// describes.

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/term"
)

func TestLoginHelp_DescribesTheStdinPasswordPath(t *testing.T) {
	long := loginCmd.Long
	const stale = "With no terminal and neither variable set, login stops with an error."
	if strings.Contains(long, stale) {
		t.Fatalf("login help still says %q, but a password piped on stdin is read", stale)
	}
	for _, want := range []string{
		"login reads the password from\nthe first line of stdin",
		"the code has no stdin form",
		"KEYORIX_MFA_CODE",
	} {
		if !strings.Contains(long, want) {
			t.Errorf("login help does not contain %q", want)
		}
	}
}

// The other half of #4943: the help names the terminal prompt and the password variables,
// as rendered by `login --help` (not only the Long field).
func TestLoginHelp_NamesThePromptAndThePasswordVariables(t *testing.T) {
	var buf strings.Builder
	loginCmd.SetOut(&buf)
	loginCmd.SetErr(&buf)
	t.Cleanup(func() { loginCmd.SetOut(nil); loginCmd.SetErr(nil) })
	_ = loginCmd.Help()
	for _, want := range []string{
		"KEYORIX_PASSWORD",
		"KEYORIX_PASSWORD_FILE",
		"no-echo prompt",
		"never taken from the command line",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("login --help does not contain %q", want)
		}
	}
}

func TestResolveLoginPassword_NoTerminalNoVariableReadsStdin(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal here, so the interactive prompt path would be taken; this test covers the non-TTY path only")
	}
	t.Setenv("KEYORIX_PASSWORD", "")
	t.Setenv("KEYORIX_PASSWORD_FILE", "")
	orig := loginPassword
	loginPassword = ""
	t.Cleanup(func() { loginPassword = orig })
	pipeStdin(t, "s3cret-from-stdin\nsecond-line-is-not-the-password\n")

	got, err := resolveLoginPassword(loginCmd)
	if err != nil {
		t.Fatalf("resolveLoginPassword with a password on stdin: %v", err)
	}
	if got != "s3cret-from-stdin" {
		t.Fatalf("resolveLoginPassword = %q, want the first stdin line", got)
	}
}

func TestResolveLoginPassword_EmptyStdinStopsWithAnError(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal here; this test covers the non-TTY path only")
	}
	t.Setenv("KEYORIX_PASSWORD", "")
	t.Setenv("KEYORIX_PASSWORD_FILE", "")
	orig := loginPassword
	loginPassword = ""
	t.Cleanup(func() { loginPassword = orig })
	pipeStdin(t, "")

	if _, err := resolveLoginPassword(loginCmd); err == nil {
		t.Fatal("expected an error when stdin holds no password")
	}
}
