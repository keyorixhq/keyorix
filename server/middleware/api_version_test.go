package middleware

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/internal/version"
)

// TestAPIVersionHeader_OnEveryResponse: whatever the wrapped handler answers (success,
// auth and permission refusals, a missing route, rate limiting, a server error, a panic
// caught by Recovery behind it), the response carries exactly one Keyorix-Api-Version
// header holding internal/version.APIVersion and nothing else.
func TestAPIVersionHeader_OnEveryResponse(t *testing.T) {
	want := strconv.Itoa(version.APIVersion)
	for _, status := range []int{200, 204, 401, 403, 404, 405, 429, 500, 503, 504} {
		h := APIVersion(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "x", status)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/secrets", nil))
		if got := rec.Header().Values(APIVersionHeader); len(got) != 1 || got[0] != want {
			t.Errorf("HTTP %d: %s = %q, want exactly [%q]", status, APIVersionHeader, got, want)
		}
	}

	// A panic behind it: Recovery (registered after APIVersion in the router) writes the
	// 500, and the header set before the panic is still sent.
	h := APIVersion(Recovery()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/secrets", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic: HTTP %d, want 500", rec.Code)
	}
	if got := rec.Header().Get(APIVersionHeader); got != want {
		t.Errorf("panic 500: %s = %q, want %q", APIVersionHeader, got, want)
	}
}
