package http

import (
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// soakPlant wraps the soak server's router with a deliberate defect when
// KEYORIX_SOAK_PLANT names one; unset (CI) it returns the router unchanged. It
// exists to prove the soak oracles still see a leak: run TestSoakBoundedGrowth
// with each plant and it must fail. Requests to probePath (the latency probe)
// are not counted and retain nothing, so the plants grow with the operation
// stream only; the latency plant slows the probe by the current count.
//
//	heap      keeps 200 bytes per request reachable
//	goroutine leaks one blocked goroutine per 50 requests
//	latency   each request takes 1% longer per 10 requests served so far
func soakPlant(tb testing.TB, next http.Handler, probePath string) http.Handler {
	plant := os.Getenv("KEYORIX_SOAK_PLANT")
	if plant == "" {
		return next
	}
	switch plant {
	case "heap", "goroutine", "latency":
	default:
		tb.Fatalf("KEYORIX_SOAK_PLANT=%q: want heap, goroutine or latency", plant)
	}
	tb.Logf("SOAK PLANT %q active: this run is expected to FAIL", plant)
	var (
		n        atomic.Int64
		mu       sync.Mutex
		retained [][]byte
		stop     = make(chan struct{})
	)
	tb.Cleanup(func() { close(stop) })
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var k int64
		if r.URL.Path == probePath {
			k = n.Load()
		} else {
			k = n.Add(1)
		}
		if plant == "latency" {
			t0 := time.Now()
			next.ServeHTTP(rw, r)
			time.Sleep(time.Duration(float64(time.Since(t0)) * float64(k) / 1000))
			return
		}
		if r.URL.Path == probePath {
			next.ServeHTTP(rw, r)
			return
		}
		if plant == "heap" {
			mu.Lock()
			retained = append(retained, make([]byte, 200))
			mu.Unlock()
		} else if k%50 == 0 {
			go func() { <-stop }()
		}
		next.ServeHTTP(rw, r)
	})
}
