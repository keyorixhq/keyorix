package azuresource

import (
	"context"
	"runtime"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/hostile"
)

// TestAzureHostileAllocAllowanceCoversGzipFanOut pins the O4 allowance of
// FuzzAzureSourceHostileEndpoint: with gzip on every response, the process-wide allocation per
// backend request (connector plus the in-process hostile server's gzip encoder) has to fit
// azHostileAllocPerRequest, because List makes one request per listed item and the flat limit
// does not grow with that count. The request count is fixed (a pristine list repeated 40
// times after one warm-up call), so the result does not depend on machine speed.
//
// It does not show that the allowance covers every program the fuzzer can generate, nor that
// the connector is bounded: that is the O4 oracle's job on the fuzz rigs.
func TestAzureHostileAllocAllowanceCoversGzipFanOut(t *testing.T) {
	p := hostile.Decode(hostile.Encode(hostile.Program{Occ: 1, Enc: 1}))
	h := hostile.New(hostile.Config{Routes: azHostileRoutes(), Program: p, TLS: true, RequestCeiling: 65000, AllocPerRequest: azHostileAllocPerRequest})
	defer h.Close()
	cl, err := azHostileClient(h)
	if err != nil {
		t.Fatal(err)
	}
	c := New(Config{VaultURL: h.URL()})
	c.newClient = func(context.Context) (azAPI, error) { return cl, nil }
	ctx := context.Background()

	if err := h.Run("azuresource.List", func(ctx context.Context) error { _, _, err := c.List(ctx); return err }); err != nil {
		t.Fatalf("pristine gzip List failed: %v", err)
	}
	r0 := h.Requests()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for range 40 {
		if _, _, err := c.List(ctx); err != nil {
			t.Fatalf("pristine gzip List failed: %v", err)
		}
	}
	runtime.ReadMemStats(&m1)
	n := h.Requests() - r0
	if n < 80 {
		t.Fatalf("premise broken: %d requests for 40 lists (want >= 2 each)", n)
	}
	perRequest := (m1.TotalAlloc - m0.TotalAlloc) / uint64(n) // #nosec G115 -- n is a non-negative count
	t.Logf("measured %d bytes per request over %d requests (allowance %d)", perRequest, n, azHostileAllocPerRequest)
	if perRequest > azHostileAllocPerRequest {
		t.Errorf("per-request allocation %d exceeds azHostileAllocPerRequest %d: O4 would charge the fan-out to the connector",
			perRequest, uint64(azHostileAllocPerRequest))
	}
}
