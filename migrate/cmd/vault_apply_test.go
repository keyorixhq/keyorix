package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// fakeKeyorixWrites answers like fakeKeyorixLookups (every by-name lookup is 404, so every item
// plans as a create) and also accepts POST /api/v1/secrets: a create whose body names failName
// answers 500, every other create answers 201.
func fakeKeyorixWrites(t *testing.T, failName string) *httptest.Server {
	t.Helper()
	return fakeKeyorixWritesLookupFail(t, failName, "")
}

// fakeKeyorixWritesLookupFail is fakeKeyorixWrites whose by-name lookup for lookupFailName answers
// 500, so that item plans as an error (a plan-time failure that never reaches a write).
func fakeKeyorixWritesLookupFail(t *testing.T, failName, lookupFailName string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/tokens":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.URL.Path == "/api/v1/secrets/by-name" && lookupFailName != "" && r.URL.Query().Get("name") == lookupFailName:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"lookup boom"}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.URL.Path == "/api/v1/secrets" && r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			if failName != "" && strings.Contains(string(body), `"name":"`+failName+`"`) {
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
	t.Cleanup(srv.Close)
	return srv
}

// runVaultApply is runVaultDry with --apply.
func runVaultApply(t *testing.T, vaultURL, keyorixURL string) (string, error) {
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
		"vault", "--apply=true", "--force=false", "--report=",
		"--server", keyorixURL, "--token", "kx_pat_abc123rest", "--project", "1", "--environment", "1",
		"--vault-addr", vaultURL, "--vault-token", "vt", "--vault-mount", "secret", "--vault-path", "",
	}, io.Discard, io.Discard)
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

func TestApply_AllWrittenExitsZero(t *testing.T) {
	out, err := runVaultApply(t, fakeVaultKV1(t, "alpha", "beta").URL, fakeKeyorixWrites(t, "").URL)
	if err != nil {
		t.Fatalf("clean apply returned %v, want nil\n%s", err, out)
	}
	if strings.Contains(out, "failed") {
		t.Fatalf("clean apply mentioned a failure:\n%s", out)
	}
}

func TestApply_FailedItemExitsNonZeroAndSummarises(t *testing.T) {
	out, err := runVaultApply(t, fakeVaultKV1(t, "alpha", "boom", "gamma").URL, fakeKeyorixWrites(t, "boom").URL)
	if err == nil {
		t.Fatalf("apply with a failed item returned nil, want an error (non-zero exit)\n%s", out)
	}
	if !strings.Contains(err.Error(), "1 item failed, 2 written") {
		t.Fatalf("error %q does not carry the summary", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if got := lines[len(lines)-1]; got != "1 item failed, 2 written" {
		t.Fatalf("last line = %q, want %q\n%s", got, "1 item failed, 2 written", out)
	}
	// The failed item is listed with its path and reason; the other two are written.
	if !strings.Contains(out, "vault:secret/boom") || !strings.Contains(out, "boom") {
		t.Fatalf("failed item not listed with path and reason:\n%s", out)
	}
	if strings.Contains(out, "s3cret") {
		t.Fatalf("output leaks a secret value:\n%s", out)
	}
}

// An item that failed at plan time (here a by-name lookup answering 500) is never written, so the
// apply must exit non-zero for it just like for a failed write (#6107: the reported run ended
// "... 69 error" with exit 0).
func TestApply_PlanTimeErrorItemExitsNonZero(t *testing.T) {
	out, err := runVaultApply(t, fakeVaultKV1(t, "alpha", "boom").URL, fakeKeyorixWritesLookupFail(t, "", "boom").URL)
	if err == nil {
		t.Fatalf("apply with a plan-time error item returned nil, want an error (non-zero exit)\n%s", out)
	}
	if !strings.Contains(err.Error(), "1 item failed, 1 written") {
		t.Fatalf("error %q does not carry the summary", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if got := lines[len(lines)-1]; got != "1 item failed, 1 written" {
		t.Fatalf("last line = %q, want %q\n%s", got, "1 item failed, 1 written", out)
	}
	if !strings.Contains(out, "  vault:secret/boom: ") || !strings.Contains(out, "HTTP 500") {
		t.Fatalf("plan-time failed item not listed with path and reason:\n%s", out)
	}
	if strings.Contains(out, "s3cret") {
		t.Fatalf("output leaks a secret value:\n%s", out)
	}
}
