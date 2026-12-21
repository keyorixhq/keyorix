package k8ssync

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// FuzzHandlerWithTokenGate pins Status.HandlerWithToken to a model of its gate.
// Refined by hand from sast-emit tuple se9d40b1a7 (crypto-compare).
//
// Model: /healthz, /readyz and /status are never gated, so none of them answers
// 401 whatever the header says. /metrics answers 200 when no token is configured
// or the header is exactly "Bearer "+token, and 401 otherwise.
//
// Not proven: timing, and the content of any response body.
func FuzzHandlerWithTokenGate(f *testing.F) {
	f.Add("s3cret", "Bearer s3cret", byte(3))  // matching: allowed (positive control)
	f.Add("", "", byte(3))                     // no token configured: open by design
	f.Add("s3cret", "", byte(3))               // no header
	f.Add("s3cret", "Bearer s3cres", byte(3))  // differs in the last byte
	f.Add("s3cret", "Bearer s3cre", byte(3))   // header is a prefix of the token
	f.Add("s3cret", "Bearer s3cret ", byte(3)) // trailing byte
	f.Add("s3cret", "bearer s3cret", byte(3))  // scheme case
	f.Add("s3cret", "", byte(0))               // probe path stays open
	f.Add("s3cret", "Bearer wrong", byte(1))   // readiness stays open
	f.Add("s3cret", "Bearer wrong", byte(2))   // status stays open

	paths := []string{"/healthz", "/readyz", "/status", "/metrics"}
	f.Fuzz(func(t *testing.T, token, auth string, p byte) {
		path := paths[int(p)%len(paths)]
		s := NewStatus()
		s.Record(Result{})
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		s.HandlerWithToken(token).ServeHTTP(rec, req)

		gated := rec.Code == http.StatusUnauthorized
		wantGated := path == "/metrics" && token != "" && auth != "Bearer "+token
		if gated != wantGated {
			t.Fatalf("health gate differs from the model: %s token len %d, header len %d: got %d, model says gated=%v", path, len(token), len(auth), rec.Code, wantGated)
		}
		if path == "/metrics" && !wantGated && rec.Code != http.StatusOK {
			t.Fatalf("health gate refused an allowed /metrics request: got %d", rec.Code)
		}
	})
}
