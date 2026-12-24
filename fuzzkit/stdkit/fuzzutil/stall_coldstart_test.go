// Code generated from internal/fuzzutil/stall_coldstart_test.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package fuzzutil

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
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
// The bound stays absolute (4 KiB) but is taken over the MINIMUM of several
// independent fresh child processes. TotalAlloc is process-wide, so noise (CI run
// 51344657371 saw 6,408 bytes where a laptop sees 592) only ever adds bytes to a
// child; the defect adds ~9.5 KiB to EVERY fresh child. One noisy child therefore
// cannot fail the test, and no noise can hide the defect.
func TestStallMonitorStartDoesNotBuildMetricTable(t *testing.T) {
	if os.Getenv(stallStartChildEnv) == "1" {
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		startStallMonitor()
		runtime.ReadMemStats(&m1)
		fmt.Printf("STALLSTART alloc=%d\n", m1.TotalAlloc-m0.TotalAlloc)
		return
	}
	const children = 3
	const limit = 4 << 10 // the metric table alone is ~10 KiB
	allocs := make([]int64, 0, children)
	for range children {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStallMonitorStartDoesNotBuildMetricTable$", "-test.count=1") // #nosec G204 G702 -- re-executes this test binary
		cmd.Env = append(os.Environ(), stallStartChildEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child process: %v\n%s", err, out)
		}
		line := ""
		for l := range strings.Lines(string(out)) {
			if strings.HasPrefix(l, "STALLSTART ") {
				line = l
			}
		}
		var alloc int64
		if _, err := fmt.Sscanf(line, "STALLSTART alloc=%d", &alloc); err != nil {
			t.Fatalf("no STALLSTART line in child output (%v):\n%s", err, out)
		}
		allocs = append(allocs, alloc)
	}
	least := slices.Min(allocs)
	t.Logf("fresh processes: starting the stall monitor allocated %v bytes, minimum %d", allocs, least)
	if least > limit {
		t.Fatalf("starting the stall monitor in a fresh process allocated at least %d bytes in every one of %d children (%v, > %d): the first runtime/metrics read (metric table) happens inside the first guarded call", least, children, allocs, limit)
	}
}
