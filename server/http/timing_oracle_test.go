package http

import (
	"net/http"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/timingct"
)

// discardWriter is a ResponseWriter that keeps nothing, so the measured time is the
// handler's and not a recorder's allocations.
type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header         { return d.h }
func (d *discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (d *discardWriter) WriteHeader(int)             {}

// TestTimingOracle_MetricsBearer measures a bearer token wrong in its last byte against
// fresh wrong tokens, through the real /metrics handler. Opt-in: KEYORIX_TIMING=1.
func TestTimingOracle_MetricsBearer(t *testing.T) {
	tok := strings.Repeat("m", 40)
	h := metricsHandlerFor(config.ServerInstanceConfig{MetricsToken: tok})
	req, err := http.NewRequest(http.MethodGet, "/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &discardWriter{h: http.Header{}}
	res := timingct.Run(t, timingct.Target{
		Name:   "http.metricsHandlerFor bearer",
		Fixed:  timingct.NearMatchHex([]byte(tok)),
		Random: timingct.RandomHex,
		Op: func(in []byte) {
			req.Header["Authorization"] = []string{"Bearer " + string(in)}
			h.ServeHTTP(w, req)
		},
	}, timingct.Config{BatchSize: 8})
	if res.Leak {
		t.Fatalf("timing differs by class: %s", res)
	}
}
