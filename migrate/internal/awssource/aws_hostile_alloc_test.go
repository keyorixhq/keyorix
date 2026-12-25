package awssource

import (
	"context"
	"runtime"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/hostile"
)

// TestAWSHostileAllocAllowanceCoversGzipFanOut pins the O4 allowance of
// FuzzAWSSourceHostileEndpoint. O4 charges the whole process, so with gzip on every response
// each backend request costs the connector's own work plus the in-process hostile server's
// gzip encoder. The measured cost per request has to fit awsHostileAllocPerRequest, because
// List makes one request per listed secret and the flat limit does not grow with that count.
// The test is deterministic: a pristine list (one secret, two requests) with gzip on every
// response, so the request count is fixed and does not depend on machine speed.
//
// It does not show that the allowance covers every program the fuzzer can generate, nor that
// the connector itself is bounded: that is the O4 oracle's job on the fuzz rigs.
func TestAWSHostileAllocAllowanceCoversGzipFanOut(t *testing.T) {
	p := hostile.Decode(hostile.Encode(hostile.Program{Occ: 1, Enc: 1}))
	h := hostile.New(awsHostileConfig(p))
	defer h.Close()

	c := New(Config{Region: "us-east-1"})
	c.newClient = func(context.Context) (smAPI, error) { return awsHostileClient(h), nil }

	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var entries int
	if err := h.Run("awssource.List", func(ctx context.Context) error {
		es, _, err := c.List(ctx)
		entries = len(es)
		return err
	}); err != nil {
		t.Fatalf("pristine gzip List failed: %v", err)
	}
	runtime.ReadMemStats(&m1)

	// Guard the premise: gzip was on and List made its list call plus a get per secret.
	if entries != 1 || h.Requests() < 2 {
		t.Fatalf("premise broken: entries=%d requests=%d (want 1 entry, >=2 requests)", entries, h.Requests())
	}
	perRequest := (m1.TotalAlloc - m0.TotalAlloc) / uint64(h.Requests()) // #nosec G115 -- Requests is a non-negative count
	t.Logf("measured %d bytes per request over %d requests (allowance %d)", perRequest, h.Requests(), awsHostileAllocPerRequest)
	if perRequest > awsHostileAllocPerRequest {
		t.Errorf("per-request allocation %d exceeds awsHostileAllocPerRequest %d: O4 would charge the fan-out to the connector",
			perRequest, uint64(awsHostileAllocPerRequest))
	}
}
