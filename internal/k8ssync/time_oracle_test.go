package k8ssync

// ORACLE-TIME-1: the 429 retry wait driven through the virtual-time oracle
// (internal/fuzzutil/timeoracle, docs/fuzzing/time-oracle.md). Each probe runs
// in its own testing/synctest bubble, so the real doWithBackoff waits on the
// bubble's fake clock and a 30 s wait lands on the exact nanosecond.
//
// The wait is jittered by up to 25%, so the two cases below are the ones whose
// wait is exact: a Retry-After above the cap (always the cap, 30 s) and a
// Retry-After of zero (always the floor, 100 ms). A Retry-After in between
// has a jittered edge and is covered by FuzzDoWithBackoffSchedule's interval
// model.

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timeoracle"
)

func backoffSubject(name, retryAfter string, wait time.Duration) timeoracle.Subject {
	return timeoracle.Subject{
		Rule: timeoracle.Rule{
			Name: name, Kind: timeoracle.KindBackoff, Config: "Retry-After " + retryAfter + "s; backoffMinWait 100ms, backoffMaxWait 30s",
			From: wait, To: -1,
		},
		Isolate: func(t testing.TB, f func(testing.TB)) {
			synctest.Test(t.(*testing.T), func(t *testing.T) { f(t) })
		},
		// decide reports whether the retry has been sent.
		Create: func(tb testing.TB, _ *timeoracle.Clock) func() bool {
			ctx, cancel := context.WithCancel(context.Background())
			rt := &boTransport{script: []boResp{{status: http.StatusTooManyRequests, ra: retryAfter}, {status: http.StatusOK}}}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://keyorix.test/v1/secrets", nil)
			if err != nil {
				tb.Fatal(err)
			}
			var wg sync.WaitGroup
			wg.Go(func() {
				if resp, err := doWithBackoff(ctx, &http.Client{Transport: rt}, req, nil); err == nil {
					_ = resp.Body.Close()
				}
			})
			tb.Cleanup(func() { cancel(); wg.Wait() })
			synctest.Wait()
			return func() bool {
				synctest.Wait()
				rt.mu.Lock()
				defer rt.mu.Unlock()
				return len(rt.attempts) >= 2
			}
		},
	}
}

func TestTimeOracle_RetryWaitCapAndFloor(t *testing.T) {
	for _, tc := range []struct {
		name, retryAfter string
		wait             time.Duration
	}{
		{"retry-wait-cap", "60", 30 * time.Second},
		{"retry-wait-floor", "0", 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeoracle.Require(t, timeoracle.Boundaries(t, time.Now(), backoffSubject(tc.name, tc.retryAfter, tc.wait)))
		})
	}
}
