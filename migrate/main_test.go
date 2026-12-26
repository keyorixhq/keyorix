package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// A failing subcommand prints exactly one "Error:" line on stderr (cobra used to print it too,
// then main printed it again) and exits 1.
func TestRun_FailingCommandPrintsErrorOnce(t *testing.T) {
	cases := map[string][]string{
		"runtime error":      {"vault", "plan-access"}, // --output is required
		"unknown flag":       {"version", "--no-such-flag"},
		"unknown subcommand": {"vault", "no-such-subcommand"},
		"flag without value": {"vault", "plan-access", "--output"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1; stderr=%q", code, stderr.String())
			}
			if n := strings.Count(stderr.String(), "Error:"); n != 1 {
				t.Fatalf("stderr has %d %q lines, want exactly 1:\n%s", n, "Error:", stderr.String())
			}
			lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
			if len(lines) != 1 {
				t.Fatalf("stderr has %d lines, want 1 (no usage dump, no duplicate):\n%s", len(lines), stderr.String())
			}
		})
	}
}

// An --apply that leaves an item unwritten ends stdout on the "N item(s) failed, M written"
// summary and repeats it on stderr as "Error: <summary>", with exit 1. The MIG-1 fidelity harness
// (scripts/vault-migration-testbed, containers tier only) reads the two streams on exactly this
// contract, so a change to it must fail here in default CI first.
func TestRun_ApplyWithFailedItemSplitsSummaryAcrossStreams(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"1"}}}`))
		case r.URL.Path == "/v1/secret" && r.URL.Query().Get("list") == "true":
			_, _ = w.Write([]byte(`{"data":{"keys":["alpha","boom"]}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/"):
			_, _ = w.Write([]byte(`{"data":{"value":"s3cret"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(vault.Close)
	keyorix := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/tokens":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.URL.Path == "/api/v1/secrets" && r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"name":"boom"`) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":7}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(keyorix.Close)

	t.Setenv("KEYORIX_CA_FILE", "")
	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("KEYORIX_TOKEN", "")
	// The vault command writes its report to os.Stdout, so capture the process stdout.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	var stderr bytes.Buffer
	code := run([]string{
		"vault", "--apply=true", "--force=false", "--report=",
		"--server", keyorix.URL, "--token", "kx_pat_abc123rest", "--project", "1", "--environment", "1",
		"--vault-addr", vault.URL, "--vault-token", "vt", "--vault-mount", "secret", "--vault-path", "",
	}, w, &stderr)
	os.Stdout = orig
	_ = w.Close()
	stdoutBytes, _ := io.ReadAll(r)
	stdout := string(stdoutBytes)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr.String())
	}
	const summary = "1 item failed, 1 written"
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if got := lines[len(lines)-1]; got != summary {
		t.Fatalf("last stdout line = %q, want %q\n%s", got, summary, stdout)
	}
	if !strings.Contains(stdout, "Failed items:") || !strings.Contains(stdout, "vault:secret/boom") {
		t.Fatalf("stdout does not list the failed item:\n%s", stdout)
	}
	// stderr also carries the "--token on the command line is insecure" warnings (the harness
	// passes tokens as flags too); the error line is printed once and comes last.
	errLines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
	if got := errLines[len(errLines)-1]; got != "Error: "+summary {
		t.Fatalf("last stderr line = %q, want %q\n%s", got, "Error: "+summary, stderr.String())
	}
	if n := strings.Count(stderr.String(), "Error:"); n != 1 {
		t.Fatalf("stderr has %d %q lines, want 1:\n%s", n, "Error:", stderr.String())
	}
	if strings.Contains(stdout+stderr.String(), "s3cret") {
		t.Fatalf("output leaks a secret value:\nstdout:\n%s\nstderr:\n%s", stdout, stderr.String())
	}
}

func TestRun_SuccessExitsZeroAndPrintsNoError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "keyorix-migrate ") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}
