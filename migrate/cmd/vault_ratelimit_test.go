package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeKeyorixRateLimited is fakeKeyorixWrites with a rate limiter in front of the creates: the
// first limit creates answer 429 (Retry-After: 0, so the test does not sleep), later ones 201.
// limit < 0 means every create is limited.
func fakeKeyorixRateLimited(t *testing.T, limit int32) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var creates atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/tokens":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.URL.Path == "/api/v1/secrets" && r.Method == http.MethodPost:
			_, _ = io.Copy(io.Discard, r.Body)
			n := creates.Add(1)
			if limit < 0 || n <= limit {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":7}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &creates
}

// TestApply_RateLimitedCreatesAreRetried: the target answers 429 to the first three creates; every
// item must still be written and the run must exit 0.
func TestApply_RateLimitedCreatesAreRetried(t *testing.T) {
	kx, creates := fakeKeyorixRateLimited(t, 3)
	out, err := runVaultApply(t, fakeVaultKV1(t, "alpha", "beta", "gamma").URL, kx.URL)
	if err != nil {
		t.Fatalf("apply against a rate-limited target returned %v, want nil\n%s", err, out)
	}
	if strings.Contains(out, "error") && !strings.Contains(out, "0 error") {
		t.Fatalf("output reports errors:\n%s", out)
	}
	if got := creates.Load(); got != 6 { // 3 limited tries + 3 successes
		t.Fatalf("target saw %d creates, want 6 (3 retried after 429, 3 written)", got)
	}
}

// TestApply_PermanentRateLimitFailsWithClearError: a target that never stops answering 429 ends
// the run non-zero, the failed items are listed with the reason, and the attempts are capped.
func TestApply_PermanentRateLimitFailsWithClearError(t *testing.T) {
	kx, creates := fakeKeyorixRateLimited(t, -1)
	out, err := runVaultApply(t, fakeVaultKV1(t, "alpha").URL, kx.URL)
	if err == nil {
		t.Fatalf("apply against a target that always answers 429 returned nil\n%s", out)
	}
	if !strings.Contains(out, "HTTP 429") || !strings.Contains(out, "gave up after") {
		t.Fatalf("output does not say the item gave up on HTTP 429:\n%s", out)
	}
	if !strings.Contains(err.Error(), "1 item failed, 0 written") {
		t.Fatalf("error %q lacks the summary", err)
	}
	if got := creates.Load(); got < 2 || got > 10 {
		t.Fatalf("target saw %d creates, want a small bounded number of attempts", got)
	}
}

// TestVaultRead_RateLimitedReadsAreRetried: Vault answers 429 to the first KV read; the item is
// still migrated.
func TestVaultRead_RateLimitedReadsAreRetried(t *testing.T) {
	var reads atomic.Int32
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"1"}}}`))
		case r.URL.Path == "/v1/secret" && r.URL.Query().Get("list") == "true":
			_, _ = w.Write([]byte(`{"data":{"keys":["alpha"]}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/"):
			if reads.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"errors":["rate limit quota exceeded"]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"value":"s3cret"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(vault.Close)
	out, err := runVaultApply(t, vault.URL, fakeKeyorixWrites(t, "").URL)
	if err != nil {
		t.Fatalf("apply with a rate-limited Vault returned %v, want nil\n%s", err, out)
	}
	if !strings.Contains(out, "vault:secret/alpha") {
		t.Fatalf("alpha was not migrated:\n%s", out)
	}
}
