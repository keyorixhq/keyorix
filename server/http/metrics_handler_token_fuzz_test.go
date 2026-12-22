package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// FuzzMetricsHandlerToken pins metricsHandlerFor to a model of its token gate.
// Refined by hand from sast-emit tuple se1ae82196 (crypto-compare).
//
// Model: with no token configured the endpoint answers 200; with a token it
// answers 200 only for the header "Bearer "+token and 401 for every other
// header; with both token keys set it answers 401 whatever the header says.
//
// Not proven: timing, and the content of the metrics body.
func FuzzMetricsHandlerToken(f *testing.F) {
	f.Add("s3cret", "Bearer s3cret", false)  // matching: allowed (positive control)
	f.Add("", "", false)                     // no token configured: open by design
	f.Add("s3cret", "", false)               // no header
	f.Add("s3cret", "Bearer s3cres", false)  // differs in the last byte
	f.Add("s3cret", "Bearer s3cret ", false) // trailing byte
	f.Add("s3cret", "Bearer s3cre", false)   // header is a prefix of the token
	f.Add("s3cret", "bearer s3cret", false)  // scheme case
	f.Add("s3cret", "Bearer  s3cret", false) // extra space
	f.Add("s3cret", "s3cret", false)         // no scheme
	f.Add("s3cret", "Bearer s3cret", true)   // both keys set: refuse everything

	f.Fuzz(func(t *testing.T, token, auth string, both bool) {
		inst := config.ServerInstanceConfig{MetricsToken: token}
		if both {
			inst.MetricsTokenFile = "metrics-token-file-that-does-not-exist"
			if token == "" {
				inst.MetricsToken = "x"
			}
		}
		want := http.StatusUnauthorized
		switch {
		case both:
		case token == "", auth == "Bearer "+token:
			want = http.StatusOK
		}

		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		metricsHandlerFor(inst).ServeHTTP(rec, req)

		if rec.Code != want {
			t.Fatalf("metrics gate differs from the model: token len %d, header len %d, both=%v: got %d, model says %d", len(token), len(auth), both, rec.Code, want)
		}
	})
}
