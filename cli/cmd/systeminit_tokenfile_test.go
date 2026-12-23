package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// N15-MIGRATE-CLI-1 (h): the first run sends the bootstrap token, and the output must say how to
// pass it without a command line. KEYORIX_BOOTSTRAP_TOKEN_FILE is the real, working way (the same
// run reads the token from such a file here), so the hint is checked against the behaviour it names.
func TestSystemInit_OutputNamesTheBootstrapTokenFile(t *testing.T) {
	isolateCLI(t)
	resetSystemInitFlags()
	t.Cleanup(resetSystemInitFlags)

	var sentToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			BootstrapToken string `json:"bootstrap_token"`
		}
		_ = json.Unmarshal(raw, &body)
		sentToken = body.BootstrapToken
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"already_initialized":false,"project":"default","environments":["development"],"user":{"id":1,"username":"admin"}}}`)
	}))
	t.Cleanup(srv.Close)

	tokenFile := filepath.Join(t.TempDir(), "bootstrap.token")
	if err := os.WriteFile(tokenFile, []byte("tok-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYORIX_ADMIN_PASSWORD", "Correct-Horse-Battery-9!")
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN", "")
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN_FILE", tokenFile)

	out, err := runCLI(t, "system", "init", "--server", srv.URL)
	if err != nil {
		t.Fatalf("system init with KEYORIX_BOOTSTRAP_TOKEN_FILE: %v", err)
	}
	if sentToken != "tok-from-file" {
		t.Fatalf("server received bootstrap token %q, want the file's content", sentToken)
	}
	if !strings.Contains(out, "KEYORIX_BOOTSTRAP_TOKEN_FILE=<that file>") || !strings.Contains(out, "chmod 0600") {
		t.Fatalf("output does not name KEYORIX_BOOTSTRAP_TOKEN_FILE:\n%s", out)
	}
	if strings.Contains(out, "tok-from-file") {
		t.Fatalf("output repeats the bootstrap token:\n%s", out)
	}
}

// No token sent (a server that needs none): no hint about passing one.
func TestSystemInit_NoBootstrapTokenNoFileNote(t *testing.T) {
	isolateCLI(t)
	resetSystemInitFlags()
	t.Cleanup(resetSystemInitFlags)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"already_initialized":false,"project":"default","environments":["development"],"user":{"id":1,"username":"admin"}}}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("KEYORIX_ADMIN_PASSWORD", "Correct-Horse-Battery-9!")
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN", "")
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN_FILE", "")

	out, err := runCLI(t, "system", "init", "--server", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "KEYORIX_BOOTSTRAP_TOKEN_FILE") {
		t.Fatalf("hint printed although no bootstrap token was sent:\n%s", out)
	}
}

// The warning for --bootstrap-token on the command line points at the file form, not only the env var.
func TestSystemInit_FlagWarningNamesTheTokenFile(t *testing.T) {
	resetSystemInitFlags()
	t.Cleanup(func() { resetSystemInitFlags(); systemInitCmd.SetErr(nil) })
	var stderr bytes.Buffer
	systemInitCmd.SetErr(&stderr)
	if err := systemInitCmd.Flags().Set("bootstrap-token", "flag-tok"); err != nil {
		t.Fatal(err)
	}
	got, err := resolveSystemInitBootstrapToken(systemInitCmd)
	if err != nil || got != "flag-tok" {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	if !strings.Contains(stderr.String(), "KEYORIX_BOOTSTRAP_TOKEN_FILE") {
		t.Fatalf("flag warning does not name KEYORIX_BOOTSTRAP_TOKEN_FILE:\n%s", stderr.String())
	}
	if strings.Contains(stderr.String(), "flag-tok") {
		t.Fatalf("warning repeats the token:\n%s", stderr.String())
	}
}
