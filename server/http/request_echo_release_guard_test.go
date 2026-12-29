package http

// FuzzHTTPRequestEchoCanary builds a fresh run (database copy, core, router) for
// every input and drops it when the input ends. A run that outlives its input
// stays on the heap for the life of the worker: one grew to 5.8 GB in 25 minutes
// (about 0.35 MB per input) and then sat at GOMEMLIMIT.
//
// The cause was the core's last-used coalescer: the run's authenticated
// requests arm its flush timer, the flush fails against the closed database, the
// timer re-arms for good and keeps the core, router, storage and *gorm.DB
// reachable. A weak pointer to each run's *gorm.DB shows it: still set after the
// run's test ended and the heap was collected. The newest run is exempt:
// NewRouter keeps package-level handler globals, which hold the last router's
// core until the next run replaces them (one run, bounded).
//
// What it does NOT measure: bytes (it says a run stayed, not how large it is),
// and the PostgreSQL variant (it needs KEYORIX_TEST_PG_DSN; its newPGRun stops
// the timer the same way).

import (
	"fmt"
	"net/http"
	"runtime"
	"testing"
	"time"
	"weak"

	"gorm.io/gorm"
)

const (
	echoReleaseRuns = 4
	// A finished run is let go of in one of two ways, and the wait covers the slower.
	// Its cleanups and connection goroutines drop it within milliseconds. But every
	// request the router served also armed chi's middleware.Timeout, a
	// context.WithTimeout of RequestTimeout whose cancel func stops the timer on
	// return; the Go runtime does not remove a stopped timer from its heap until
	// the timer's own deadline passes (or the heap is next compacted, which is
	// per-P and does not run on an idle P). That timer's closure holds the request
	// context, whose chi route context holds the router, core, storage and
	// *gorm.DB. So a healthy run can stay reachable for up to RequestTimeout after
	// its last request, however fast the cleanups were: 20 s was not enough, and
	// releases of 43 to 58 s were measured under CPU load (heap dump: timer heap
	// -> timer closure -> timerCtx -> chi route context -> handler -> core ->
	// store -> *gorm.DB). The margin covers a loaded runner running that timer late.
	//
	// A run that really leaks is never collected, so a longer wait costs nothing
	// when the guard is green and only delays the failure when it is red.
	echoReleaseWait = RequestTimeout + 30*time.Second
)

func TestRequestEchoRunsAreReleased(t *testing.T) {
	fx := newRequestEchoFixture(t)
	// The secret create route as admin (principal 0): an authenticated request,
	// which arms the timer. Located by pattern, as addRequestEchoSeeds does.
	route := -1
	for i, rt := range fx.routes {
		if rt.Method == http.MethodPost && rt.Pattern == "/api/v1/secrets/" {
			route = i
		}
	}
	if route < 0 {
		t.Fatal("no POST /api/v1/secrets/ route in the router")
	}
	var dbs []weak.Pointer[gorm.DB]
	for i := range echoReleaseRuns {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r, invalid := runRequestEcho(t, fx, t.TempDir(), requestEchoInput{route: uint16(route), shape: uint8(i)}, requestEchoRules(), nil, nil)
			if invalid != "" {
				t.Fatal(invalid)
			}
			dbs = append(dbs, weak.Make(r.db))
		})
	}
	older := dbs[:len(dbs)-1] // the newest run: see the exemption above
	live := len(older)
	for deadline := time.Now().Add(echoReleaseWait); live > 0 && time.Now().Before(deadline); {
		runtime.GC()
		live = 0
		for _, p := range older {
			if p.Value() != nil {
				live++
			}
		}
		if live > 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if live > 0 {
		t.Fatalf("%d of %d finished echo runs are still reachable %v after they ended: something a run starts outlives it "+
			"(more than RequestTimeout plus margin, so not chi's request timer; likely the core's last-used timer: stop it with StopLastUsed in t.Cleanup in newRun)", live, len(older), echoReleaseWait)
	}
}
