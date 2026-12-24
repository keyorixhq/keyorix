// Code generated from internal/fuzzutil/stall_coldstart_test.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package fuzzutil

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// stallStartChildEnv marks the child process of
// TestStallMonitorStartDoesNotBuildMetricTable.
const stallStartChildEnv = "FUZZUTIL_STALLSTART_CHILD"

// TestStallMonitorStartDoesNotBuildMetricTable guards the init() half of
// INV-FUZZUTIL-first-guard-call-allocates-nothing-extra for every Guard caller,
// not only resguard (which also calls Prime): in a FRESH process, starting the
// stall monitor (what the first Guard call does) must not be the process's first
// runtime/metrics read, which builds the runtime's metric table (~10 KiB) inside
// whatever window the caller is measuring. Red without the init(): ~11 KiB.
// It does not cover the monitor's goroutine, ticker and sample slice (~1-2 KiB),
// which only Prime moves out of a measured window.
//
// The bound is relative, not absolute: TotalAlloc is process-wide, so a fixed
// byte limit also counts whatever else allocates in the window (CI run
// 51344657371 saw 6,408 bytes where a laptop sees 592). The child therefore first
// measures the same work as the monitor's start minus the runtime/metrics read
// (stallStartBaselineWork), in the same process and the same cold state, and the
// test bounds only the difference.
func TestStallMonitorStartDoesNotBuildMetricTable(t *testing.T) {
	if os.Getenv(stallStartChildEnv) == "1" {
		window := func(f func()) int64 {
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			f()
			runtime.ReadMemStats(&m1)
			return int64(m1.TotalAlloc - m0.TotalAlloc)
		}
		// The first baseline window is the cold one (first goroutine, first ticker);
		// the largest of three is the noise this process shows for this work.
		var baseline int64
		for range 3 {
			baseline = max(baseline, window(stallStartBaselineWork))
		}
		fmt.Printf("STALLSTART alloc=%d baseline=%d\n", window(startStallMonitor), baseline)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestStallMonitorStartDoesNotBuildMetricTable$", "-test.count=1") // #nosec G204 G702 -- re-executes this test binary
	cmd.Env = append(os.Environ(), stallStartChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, out)
	}
	var alloc, baseline int64
	line := ""
	for l := range strings.Lines(string(out)) {
		if strings.HasPrefix(l, "STALLSTART ") {
			line = l
		}
	}
	if _, err := fmt.Sscanf(line, "STALLSTART alloc=%d baseline=%d", &alloc, &baseline); err != nil {
		t.Fatalf("no STALLSTART line in child output (%v):\n%s", err, out)
	}
	extra := alloc - baseline
	t.Logf("fresh process: starting the stall monitor allocated %d bytes, the same work without the metrics read %d, difference %d", alloc, baseline, extra)
	const limit = 4 << 10 // above the baseline; the metric table alone is ~10 KiB
	if extra > limit {
		t.Fatalf("starting the stall monitor in a fresh process allocated %d bytes, %d more than the same work without a runtime/metrics read (> %d): the first runtime/metrics read (metric table) happens inside the first guarded call", alloc, extra, limit)
	}
}

// stallStartBaselineWork is startStallMonitor's work without the runtime/metrics
// read: a time stamp, the sample slice, a ticker and a goroutine that stops it.
func stallStartBaselineWork() {
	_ = time.Now()
	_ = newHeapSamples()
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(stallTick)
		t.Stop()
		close(done)
	}()
	<-done
}
