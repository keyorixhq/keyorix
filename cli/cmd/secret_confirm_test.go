package cmd

// secret create/update/rotate: a value typed at the hidden prompt is asked twice on a
// terminal (CLI-CONFIRM-PROMPTS-1); a value from --value, --from-file or a pipe is not.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestSecretRotate_EmptyPromptKeepsHint(t *testing.T) {
	srv, hits := hitCounter(t)
	setPATCreds(t, srv)
	rotateID, rotateValue = 1, ""
	defer func() { rotateID = 0 }()
	scriptedTerminal(t, "")

	cmd := &cobra.Command{}
	cmd.Flags().StringVar(&rotateValue, "value", "", "")
	var err error
	captureStderr(t, func() { err = runSecretRotate(cmd, nil) })
	if err == nil || !strings.Contains(err.Error(), "enter it at the prompt, or pipe it on stdin") {
		t.Fatalf("err = %v, want the value-required refusal with its hint", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("API called %d times after an empty value, want 0", n)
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

// A value piped into a prompt-reading secret command is stored whole: a multi-line value
// (PEM key, JSON, certificate) must not be cut to its first line (REVIEW-5101-DEEP-1).
func TestSecretPipedMultilineStoredWhole(t *testing.T) {
	const pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"

	pipe := func(t *testing.T) *int {
		t.Helper()
		reads := scriptedTerminal(t)
		stdinIsTerminal = func() bool { return false }
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.WriteString(pem + "\n"); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		origIn := os.Stdin
		os.Stdin = r
		resetStdinReader()
		t.Cleanup(func() { os.Stdin = origIn; resetStdinReader(); _ = r.Close() })
		return reads
	}
	// recordBody is an API stand-in that keeps the last request body.
	recordBody := func(t *testing.T) *string {
		t.Helper()
		var body string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"data":{"id":1,"name":"x"}}`)
		}))
		t.Cleanup(srv.Close)
		setPATCreds(t, srv)
		return &body
	}
	sentValue := func(t *testing.T, body string) string {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatalf("request body %q: %v", body, err)
		}
		v, _ := m["value"].(string)
		if nv, ok := m["new_value"].(string); ok {
			v = nv
		}
		return v
	}

	t.Run("create", func(t *testing.T) {
		reads := pipe(t)
		secretCreateInteractive = true
		defer func() { secretCreateInteractive = false }()
		var got []byte
		var err error
		captureStderr(t, func() { got, err = resolveSecretCreateValue() })
		if err != nil || string(got) != pem {
			t.Fatalf("got %q, %v; want the whole piped value", got, err)
		}
		if *reads != 0 {
			t.Errorf("no-echo reads = %d, want 0 for a pipe", *reads)
		}
	})

	t.Run("update", func(t *testing.T) {
		pipe(t)
		body := recordBody(t)
		secretUpdateID, secretUpdateInteractive = 1, true
		defer func() { secretUpdateID, secretUpdateInteractive = 0, false }()
		var err error
		captureStdoutAndStderr(t, func() { err = runSecretUpdate(&cobra.Command{}, nil) })
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		if v := sentValue(t, *body); v != pem {
			t.Fatalf("update sent value %q, want the whole piped value", v)
		}
	})

	t.Run("rotate", func(t *testing.T) {
		pipe(t)
		body := recordBody(t)
		rotateID, rotateValue = 1, ""
		defer func() { rotateID = 0 }()
		cmd := &cobra.Command{}
		cmd.Flags().StringVar(&rotateValue, "value", "", "")
		var err error
		captureStdoutAndStderr(t, func() { err = runSecretRotate(cmd, nil) })
		if err != nil {
			t.Fatalf("rotate: %v", err)
		}
		if v := sentValue(t, *body); v != pem {
			t.Fatalf("rotate sent value %q, want the whole piped value", v)
		}
	})
}
