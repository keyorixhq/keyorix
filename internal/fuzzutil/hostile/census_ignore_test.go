package hostile

import "testing"

// TestCensusIgnoresStallMonitorOnly: the process-wide stall monitor starts
// lazily, once, on the first deadline-miss path. Started inside a harness's
// census window it must not count as an O3 leak (Finish would wait the whole
// leakWindow and then fail the input), while every other goroutine, including
// other fuzzutil helpers, still must.
func TestCensusIgnoresStallMonitorOnly(t *testing.T) {
	const stall = "github.com/keyorixhq/keyorix/internal/fuzzutil.startStallMonitor.func1.1 <- created by github.com/keyorixhq/keyorix/internal/fuzzutil.startStallMonitor.func1 in goroutine 1804"
	if !ignoredGoroutine(stall) {
		t.Errorf("stall monitor goroutine is counted as a leak: %q", stall)
	}
	for _, key := range []string{
		"github.com/keyorixhq/keyorix/internal/k8ssync.(*Fetcher).fetch.func1 <- created by github.com/keyorixhq/keyorix/internal/k8ssync.(*Fetcher).fetch in goroutine 7",
		"github.com/keyorixhq/keyorix/internal/fuzzutil.Guard.func1 <- created by github.com/keyorixhq/keyorix/internal/fuzzutil.Guard in goroutine 7",
		"net/http.(*persistConn).readLoop <- created by net/http.(*Transport).dialConn in goroutine 7",
	} {
		if ignoredGoroutine(key) {
			t.Errorf("goroutine wrongly ignored by the O3 census: %q", key)
		}
	}
	before := map[string]int{}
	after := map[string]int{"github.com/keyorixhq/keyorix/internal/k8ssync.(*Fetcher).fetch.func1 <- created by x": 1}
	if lk := leaked(before, after); len(lk) != 1 {
		t.Errorf("a real leaked goroutine must still be reported, got %v", lk)
	}
}
