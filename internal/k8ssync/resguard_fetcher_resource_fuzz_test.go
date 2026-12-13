package k8ssync

// resguard_fetcher_resource_fuzz_test.go wires the shared resguard resource layer
// (internal/fuzzutil/resguard) around the k8ssync Keyorix fetcher, closing the one
// oracle the existing FuzzKeyorixFetcherHostileServer does NOT cover: that a hostile or
// broken server cannot make a single secret resolution LOOP or ALLOCATE without bound.
//
// Why this target and not the existing hostile one: FuzzKeyorixFetcherHostileServer
// checks CORRECTNESS (fail-closed, right value, right scope, canary) and caps the server
// at a small RequestCeiling, so it never measures a call as a RESOURCE cost. This target
// meters the HTTP round-trips (NetMeter) and allocation (resguard sampled alloc) of each
// FetchWithExpiry. Until ADR-133 the fetcher walked the environment's secret list page by
// page with a server-supplied page count (finding e1ae25bf8a95148c, O8); it now asks
// GET /api/v1/secrets/by-name once, so the request count is a constant and the volume per
// call is bounded by three capped bodies (see TestResguardK8sSyncOversizedAnswerRedGreen for
// the meter's red/green proof).
//
// Meters enabled and why:
//   - NetMeter (air-gap + dials + net_bytes_in): the fetcher must only ever dial its
//     configured loopback server (never a redirect-chosen host). Note HTTP keep-alive
//     reuses ONE TCP connection across the whole resolution, so the dial COUNT stays ~1
//     whatever the number of requests; net_bytes_in (cumulative response volume) is the
//     meter that sees volume.
//   - alloc_bytes (sampled): a response shape that makes the JSON decode allocate
//     super-linearly would show here even though each body is LimitReader-capped.
//   - goroutines / open fds (local, like the connect pilot): a per-request leak across the
//     fuzz run.
// Disk/sleep/DB meters are NOT enabled: the fetcher writes no temp files, performs no
// virtual sleep, and touches no database on this path.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

const resguardK8sSyncBudgetPath = "testdata/resguard-k8ssync-fetcher.json"

// resReader is a tiny deterministic consumer of fuzz bytes.
type resReader struct {
	b []byte
	i int
}

func (r *resReader) u8() byte {
	if r.i >= len(r.b) {
		return 0
	}
	v := r.b[r.i]
	r.i++
	return v
}

// resCtx bounds a FetchWithExpiry call so a stuck server cannot hold the test.
func resCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 15*time.Second)
}

// fetcherResourceShape parameterises the server: the padding the by-name answer carries
// in an extra field, the served value, and a forced by-name status.
type fetcherResourceShape struct {
	padBytes   int    // extra bytes in the by-name answer's description
	value      string // value the value route returns
	listStatus int    // forced by-name status; 0 => 200
}

func fetcherResourceServer(shape fetcherResourceShape) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/projects/7/environments", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"environments":[{"ID":3,"Name":"prod"}]}}`))
	})
	mux.HandleFunc("/api/v1/secrets/by-name", func(w http.ResponseWriter, _ *http.Request) {
		if shape.listStatus != 0 {
			w.WriteHeader(shape.listStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"id":42,"name":"db-pass","project_id":7,"environment_id":3,"description":%q}}`, bytes.Repeat([]byte{'d'}, shape.padBytes))
	})
	mux.HandleFunc("/api/v1/secrets/42", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(shape.value)
		_, _ = fmt.Fprintf(w, `{"data":{"value":%s,"secret":{"id":42,"project_id":7,"environment_id":3,"expiration":null}}}`, b)
	})
	return httptest.NewServer(mux)
}

// meteredFetcher builds a fetcher whose HTTP transport is routed through the NetMeter, so
// every dial is counted and air-gapped (a non-loopback dial fails).
func meteredFetcher(baseURL string, nm *resguard.NetMeter) *KeyorixFetcher {
	fe := NewKeyorixFetcher(baseURL, hostileFetchToken, 7)
	fe.hc.Transport = nm.Transport()
	return fe
}

// FuzzK8sSyncFetcherResource meters FetchWithExpiry against a server whose response shape
// is fuzz-controlled (bounded page count to keep throughput high — the UNBOUNDED case is
// proven by the dedicated red/green test). Oracles: air-gap (no non-loopback dial), the
// calibrated resguard budget (dials / net_bytes_in / alloc stay bounded), and no
// goroutine/fd leak across inputs.
func FuzzK8sSyncFetcherResource(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 1, 8})   // small padding, small value
	f.Add([]byte{3, 1, 200}) // more padding, bigger value
	f.Add([]byte{2, 0, 0})   // empty value
	f.Add([]byte{255, 1, 255})

	nm := resguard.NewNetMeter()
	probe := resguard.New(f, resguard.Options{SampleEvery: 32, Net: nm})

	budget, err := resguard.LoadBudget(resguardK8sSyncBudgetPath)
	haveBudget := err == nil
	if !haveBudget {
		f.Logf("no committed budget at %s (run TestResguardK8sSyncCalibrate with RESGUARD_CALIBRATE=1); metering without a ceiling", resguardK8sSyncBudgetPath)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		b := &resReader{b: data}
		shape := fetcherResourceShape{
			padBytes: int(b.u8()),
			value:    string(bytes.Repeat([]byte{'v'}, int(b.u8()))),
		}
		_ = b.u8()
		srv := fetcherResourceServer(shape)
		defer srv.Close()

		fe := meteredFetcher(srv.URL, nm)

		ctx, cancel := resCtx()
		cost := probe.Measure(len(data), func() {
			_, _, _ = fe.FetchWithExpiry(ctx, "prod/db-pass")
		})
		cancel()
		resguard.FeedCoverage(cost)

		if cost.NonLoopbackDials > 0 {
			t.Fatalf("AIR-GAP: fetcher made %d non-loopback dial(s) — it must only reach its configured loopback server", cost.NonLoopbackDials)
		}
		if haveBudget {
			budget.Check(t.Fatalf, cost)
		}
	})
}

// measureShape runs one FetchWithExpiry against a server of the given shape and returns
// its metered Cost. Used by calibration and the red/green proof.
func measureShape(tb testing.TB, probe *resguard.Probe, nm *resguard.NetMeter, shape fetcherResourceShape) resguard.Cost {
	tb.Helper()
	srv := fetcherResourceServer(shape)
	defer srv.Close()
	fe := meteredFetcher(srv.URL, nm)
	ctx, cancel := resCtx()
	defer cancel()
	return probe.Measure(0, func() { _, _, _ = fe.FetchWithExpiry(ctx, "prod/db-pass") })
}

// TestResguardK8sSyncCalibrate (RESGUARD_CALIBRATE=1) derives the committed budget from a
// benign corpus (small answers, small values). dials and net_bytes_in are put in
// ModeAbsolute: the per-request response is size-bounded (maxResponseBodyBytes) and the
// benign dial count is small and input-size-independent, so an absolute ceiling is the
// right model (a padded fuzz input must not buy a larger dial budget).
func TestResguardK8sSyncCalibrate(t *testing.T) {
	if os.Getenv("RESGUARD_CALIBRATE") == "" {
		t.Skip("set RESGUARD_CALIBRATE=1 to (re)write " + resguardK8sSyncBudgetPath)
	}
	nm := resguard.NewNetMeter()
	probe := resguard.New(t, resguard.Options{SampleEvery: 1, Net: nm})
	var samples []resguard.Cost
	for range 32 {
		samples = append(samples,
			measureShape(t, probe, nm, fetcherResourceShape{value: "small-secret-value"}),
			measureShape(t, probe, nm, fetcherResourceShape{padBytes: 200, value: "v"}),
		)
	}
	budget := resguard.Calibrate("k8ssync-fetcher-resource", samples, 8)
	budget.KeepOnly("dials", "net_bytes_in", "alloc_bytes")
	budget.UseAbsolute("dials", "net_bytes_in")
	if err := budget.WriteJSON(resguardK8sSyncBudgetPath); err != nil {
		t.Fatalf("write budget: %v", err)
	}
	t.Logf("wrote %s: %+v", resguardK8sSyncBudgetPath, budget.Meters)
}

// TestResguardK8sSyncOversizedAnswerRedGreen is the red/green proof for the net_bytes_in
// oracle on the by-name path (it replaced the pagination reproducer: the page walk is gone).
//
//	GREEN: a benign by-name answer -> well under the absolute ceiling.
//	RED:   a by-name answer padded with ~1 MiB -> the meter fires, so the budget is
//	       live and would notice a regression that reads more than a few small bodies.
//
// What this does NOT show: that the request COUNT is bounded (a dial meter cannot see it
// under keep-alive); TestFetcher_RequestsPerCallAreConstant does.
func TestResguardK8sSyncOversizedAnswerRedGreen(t *testing.T) {
	budget, err := resguard.LoadBudget(resguardK8sSyncBudgetPath)
	if err != nil {
		t.Skipf("no committed budget at %s yet (run TestResguardK8sSyncCalibrate with RESGUARD_CALIBRATE=1): %v", resguardK8sSyncBudgetPath, err)
	}
	nm := resguard.NewNetMeter()
	probe := resguard.New(t, resguard.Options{SampleEvery: 1, Net: nm})

	fire := func(shape fetcherResourceShape) (bool, resguard.Cost) {
		cost := measureShape(t, probe, nm, shape)
		fired := false
		budget.Check(func(string, ...any) { fired = true }, cost)
		return fired, cost
	}

	if fired, cost := fire(fetcherResourceShape{value: "ok"}); fired {
		t.Fatalf("GREEN FAILED: a benign resolution (%d dials, %d bytes in) tripped the budget", cost.Dials, cost.NetBytesIn)
	}
	fired, cost := fire(fetcherResourceShape{padBytes: 1 << 20, value: "ok"})
	if !fired {
		t.Fatalf("RED FAILED: a 1 MiB by-name answer (%d bytes in) did NOT trip the budget: the oracle proves nothing", cost.NetBytesIn)
	}
	t.Logf("meter live: oversized answer read %d response bytes", cost.NetBytesIn)
}
