package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// fakeVaultKV1 serves a KV v1 mount "secret" holding the given leaf names, each with one field.
func fakeVaultKV1(t *testing.T, leaves ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"1"}}}`))
		case r.URL.Path == "/v1/secret" && r.URL.Query().Get("list") == "true":
			keys := `"` + strings.Join(leaves, `","`) + `"`
			_, _ = w.Write([]byte(`{"data":{"keys":[` + keys + `]}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/"):
			_, _ = w.Write([]byte(`{"data":{"value":"s3cret"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakeKeyorixLookups answers the preflight token list with nothing identifiable (so the scope
// checks are skipped) and every by-name lookup with 404, except a name containing failName, which
// answers 500 so the plan item for it is an Error.
func fakeKeyorixLookups(t *testing.T, failName string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/tokens":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			if failName != "" && strings.Contains(r.URL.Query().Get("name"), failName) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// runVaultDry runs `keyorix-migrate vault` as a dry run and returns what it wrote to stdout and
// the command error (the one main turns into a non-zero exit). Every flag is passed explicitly:
// the package-level flag variables keep their values between Execute calls.
func runVaultDry(t *testing.T, vaultURL, keyorixURL string) (string, error) {
	t.Helper()
	t.Setenv(caFileEnv, "")
	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("KEYORIX_TOKEN", "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	runErr := Execute([]string{
		"vault", "--apply=false", "--force=false", "--report=", "--ca-file=",
		"--server", keyorixURL, "--token", "kx_pat_abc123rest", "--project", "1", "--environment", "1",
		"--vault-addr", vaultURL, "--vault-token", "vt", "--vault-mount", "secret", "--vault-path", "",
	}, io.Discard, io.Discard)
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

func TestDryRun_CleanPlanExitsZeroAndSaysSo(t *testing.T) {
	out, err := runVaultDry(t, fakeVaultKV1(t, "alpha", "beta").URL, fakeKeyorixLookups(t, "").URL)
	if err != nil {
		t.Fatalf("clean dry run returned %v, want nil\n%s", err, out)
	}
	if !strings.Contains(out, "0 error") || !strings.Contains(out, "Dry run only — pass --apply") {
		t.Fatalf("clean dry run output lacks the summary or the --apply hint:\n%s", out)
	}
	if strings.Contains(out, "nothing written") {
		t.Fatalf("clean dry run printed the error line:\n%s", out)
	}
}

func TestDryRun_WithErrorsExitsNonZeroAndEndsOnTheCount(t *testing.T) {
	out, err := runVaultDry(t, fakeVaultKV1(t, "alpha", "boom").URL, fakeKeyorixLookups(t, "boom").URL)
	if err == nil {
		t.Fatalf("dry run with an erroring item returned nil, want an error (non-zero exit)\n%s", out)
	}
	if !strings.Contains(err.Error(), "1 error") {
		t.Fatalf("error %q does not name the error count", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if got := lines[len(lines)-1]; got != "1 error, nothing written" {
		t.Fatalf("last line = %q, want %q\n%s", got, "1 error, nothing written", out)
	}
	if strings.Contains(out, "pass --apply") {
		t.Fatalf("a dry run with errors must not invite --apply:\n%s", out)
	}
}
