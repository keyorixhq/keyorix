package cmd

// A second-factor or recovery code typed at a prompt must not be echoed. `mfa activate` and
// `mfa stepup` used to read it with promptLine, which leaves the terminal in its default mode:
// the code showed on screen and stayed in the scrollback. The prompts now use the no-echo
// path when stdin is a terminal and still take a piped or file stdin unchanged.
//
// github.com/creack/pty is not a dependency of cli/, so a terminal is stood in for by the
// stdinIsTerminal / readHiddenLine seams; the real pty walk is docs/operations/pg-pilot-proof.md
// section 5.3. The terminal stand-in leaves a different line on the real stdin pipe: a prompt
// that skips the no-echo path reads that line instead of the code and fails the equality check,
// so the test cannot pass by reading the wrong source.

import (
	"io"
	"os"
	"strings"
	"testing"
)

const (
	hiddenCode = "483920-hidden"
	pipedCode  = "recovery-piped-7"
	// left on the stdin pipe when a terminal is simulated: what a line-reading prompt would take.
	echoedLine = "ECHOED-LINE-SENTINEL"
)

type codePrompt struct {
	name   string
	prompt string // text the prompt writes to stderr
	call   func(t *testing.T) (string, error)
}

func codePrompts() []codePrompt {
	return []codePrompt{
		{"mfa activate", "Enter TOTP code from your authenticator app: ", func(*testing.T) (string, error) { return promptMFAActivateCode() }},
		{"mfa stepup", "Enter TOTP or recovery code: ", func(*testing.T) (string, error) { return promptMFAStepUpCode() }},
		{"mfa-reset", "Enter your current authenticator (TOTP) code to confirm this request: ", func(t *testing.T) (string, error) {
			t.Setenv("KEYORIX_MFA_CODE", "")
			t.Setenv("KEYORIX_MFA_CODE_FILE", "")
			_ = os.Unsetenv("KEYORIX_MFA_CODE")
			_ = os.Unsetenv("KEYORIX_MFA_CODE_FILE")
			return mfaResetCode("request")
		}},
		{"login", "Authenticator code (or an unused recovery code): ", func(t *testing.T) (string, error) {
			t.Setenv("KEYORIX_MFA_CODE", "")
			t.Setenv("KEYORIX_MFA_CODE_FILE", "")
			_ = os.Unsetenv("KEYORIX_MFA_CODE")
			_ = os.Unsetenv("KEYORIX_MFA_CODE_FILE")
			old := loginMFACode
			loginMFACode = ""
			t.Cleanup(func() { loginMFACode = old })
			return resolveMFACode(loginCmd)
		}},
	}
}

// fakeTerminal makes stdin look like a terminal whose no-echo read returns code, and counts
// how often it was read.
func fakeTerminal(t *testing.T, code string) *int {
	t.Helper()
	origIs, origRead := stdinIsTerminal, readHiddenLine
	reads := 0
	stdinIsTerminal = func() bool { return true }
	readHiddenLine = func() ([]byte, error) { reads++; return []byte(code), nil }
	t.Cleanup(func() { stdinIsTerminal, readHiddenLine = origIs, origRead })
	return &reads
}

func TestCodePrompts_HiddenOnTerminal(t *testing.T) {
	for _, p := range codePrompts() {
		t.Run(p.name, func(t *testing.T) {
			pipeStdin(t, echoedLine+"\n")
			reads := fakeTerminal(t, hiddenCode)
			var got string
			var err error
			out := captureStderr(t, func() { got, err = p.call(t) })
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if got != hiddenCode {
				t.Fatalf("code = %q, want %q (read through the no-echo path, not as a line)", got, hiddenCode)
			}
			if *reads != 1 {
				t.Errorf("no-echo reads = %d, want 1", *reads)
			}
			if strings.Contains(out, hiddenCode) || strings.Contains(out, echoedLine) {
				t.Errorf("code written to the output stream: %q", out)
			}
			if !strings.Contains(out, p.prompt) {
				t.Errorf("prompt %q missing from output %q", p.prompt, out)
			}
		})
	}
}

func TestCodePrompts_PipedStdinStillAccepted(t *testing.T) {
	for _, p := range codePrompts() {
		for _, in := range []struct{ name, text string }{{"terminated", pipedCode + "\n"}, {"unterminated", pipedCode}} {
			t.Run(p.name+"/"+in.name, func(t *testing.T) {
				pipeStdin(t, in.text)
				origRead := readHiddenLine
				called := false
				readHiddenLine = func() ([]byte, error) { called = true; return nil, io.EOF }
				t.Cleanup(func() { readHiddenLine = origRead })
				var got string
				var err error
				captureStderr(t, func() { got, err = p.call(t) })
				if p.name == "login" {
					// resolveMFACode refuses a non-terminal stdin by design (it names
					// KEYORIX_MFA_CODE instead of blocking); the pipe contract is for the
					// two commands that fall back to a line read.
					if err == nil {
						t.Fatalf("login read a code from a pipe: %q", got)
					}
					return
				}
				if err != nil || got != pipedCode {
					t.Fatalf("got %q, %v; want %q", got, err, pipedCode)
				}
				if called {
					t.Error("no-echo read used for a non-terminal stdin")
				}
			})
		}
	}
}
