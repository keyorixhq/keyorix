package http

// soak_latency_drift_test.go -- calibration of the soak's latency oracle
// (checkLatencyDrift) on both sides: a single slow sample must not fail a run,
// a drift that lasts must (#4389).

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// driftRecorder keeps what the oracle reports instead of failing the test.
type driftRecorder struct {
	testing.TB
	errs []string
}

func (r *driftRecorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func (r *driftRecorder) Helper() {}

// driftSamples builds samples every 150 ops with the probe p50 in ms and a
// control p50 of 1 ms in every window: the probe moves and the runner does not.
func driftSamples(ms ...int) []soakSample {
	ctrl := make([]int, len(ms))
	for i := range ctrl {
		ctrl[i] = 1
	}
	return driftPairs(ms, ctrl)
}

// driftLine is a straight line of probe p50s in ms over 16 windows: 100 at the op-0
// sample and at the first window after it, 100+rise at the last.
func driftLine(rise int) []int {
	ms := []int{100}
	for i := range 15 {
		ms = append(ms, 100+int(math.Round(float64(rise*i)/14)))
	}
	return ms
}

// driftPairs builds samples with the probe and control p50 in ms per window.
func driftPairs(probe, ctrl []int) []soakSample {
	ss := make([]soakSample, len(probe))
	for i := range probe {
		ss[i] = soakSample{
			ops:      i * 150,
			probeP50: time.Duration(probe[i]) * time.Millisecond,
			ctrlP50:  time.Duration(ctrl[i]) * time.Millisecond,
		}
	}
	return ss
}

func TestSoakLatencyDriftOracle_Calibration(t *testing.T) {
	// The probe latencies of three queue failures. In each the runner was slow for a
	// while; the old oracle read only the probe and failed. Measured against the
	// control in the same window, the same burst is a burst of both.
	run44022419994 := []int{24, 24, 26, 23, 23, 23, 26, 23, 52, 23, 141}
	http5 := []int{14, 4, 5, 4, 5, 5, 5, 5, 66, 24, 62} // #5061, Postgres, 2026-12-03
	sameBurst := func(probe []int, base int) []int {
		ctrl := make([]int, len(probe))
		for i, p := range probe {
			ctrl[i] = max(1, p/base) // the control slows by the same factor as the probe
		}
		return ctrl
	}

	cases := []struct {
		name    string
		samples []soakSample
		// again is the probe p50 in ms (control 1 ms) of the windows of the extension
		// the oracle drives when it suspects a drift; nil means no extension (nil extend).
		again   []int
		wantErr bool
	}{
		{name: "flat", samples: driftSamples(24, 24, 24, 24, 24, 24, 24, 24)},
		{name: "too few samples to judge", samples: driftSamples(24, 900, 900)},
		// The op-0 warm-up sample is not part of the early window.
		{name: "slow warm-up sample", samples: driftSamples(141, 24, 26, 23, 23, 23, 26, 23, 24, 23, 24)},
		{name: "one slow last sample", samples: driftSamples(24, 24, 26, 23, 23, 23, 26, 23, 24, 23, 141)},
		{name: "queue run 44022419994, burst on the runner", samples: driftPairs(run44022419994, sameBurst(run44022419994, 23))},
		{name: "http-5 queue run, burst on the runner", samples: driftPairs(http5, sameBurst(http5, 5)), again: []int{5, 4, 5, 5, 4}},
		// The same probe tables with a control that did not move: the server itself got
		// slower, which is what the oracle is for. An extension that stays slow keeps it
		// reported; back to baseline (early is 4) it was a burst.
		{name: "http-5 table, control flat, back to baseline over more ops", samples: driftSamples(http5...), again: []int{5, 4, 5, 5, 4}},
		{name: "http-5 table, control flat, still slow over more ops", samples: driftSamples(http5...), again: []int{60, 62, 58, 66, 61}, wantErr: true},
		{name: "sustained growth over the last third", samples: driftSamples(24, 24, 26, 23, 23, 24, 25, 60, 110, 120, 130), again: []int{140, 150, 160, 170, 180}, wantErr: true},
		{name: "steady climb", samples: driftSamples(20, 30, 45, 60, 80, 100, 120, 140, 160, 180, 200), again: []int{220, 240, 260, 280, 300}, wantErr: true},
		// One window does not move the line: one fast window does not hide a drift and
		// one slow window does not make one.
		{name: "drift with one fast window in the extension", samples: driftSamples(http5...), again: []int{60, 4, 62, 66, 64}, wantErr: true},
		{name: "burst with one slow window in the extension", samples: driftSamples(http5...), again: []int{4, 12, 4, 5, 4}},
		// Real runs (probe/control x100, SOAK-FLAKE-1): a healthy SQLite run whose
		// early windows were fast stepped up once and stayed there (1.55x early over
		// the extension; line 1.85x); the weakest planted slowdown of 1% per 10
		// requests kept climbing (1.76x early; line 2.42x).
		{name: "healthy run that stepped up once", samples: driftSamples(156, 149, 156, 157, 228, 143, 150, 211, 186, 240, 227), again: []int{221, 247, 242, 240, 390}},
		{name: "weakest planted drift", samples: driftSamples(225, 281, 407, 392, 379, 409, 710, 475, 531, 690, 657), again: []int{690, 689, 758, 640, 802}, wantErr: true},
		{name: "under suspect is not extended", samples: driftSamples(100, 100, 100, 100, 100, 105, 110, 110, 110, 110, 110)},
		// Pins the tolerance from both sides: a straight line over the run and the
		// extension that ends 2.1x (over) and 1.9x (under) its start.
		{name: "line just over the tolerance", samples: driftSamples(driftLine(110)[:11]...), again: driftLine(110)[11:], wantErr: true},
		{name: "line just under the tolerance", samples: driftSamples(driftLine(90)[:11]...), again: driftLine(90)[11:]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extended := 0
			extend := func() []soakSample {
				extended++
				if tc.again == nil {
					t.Fatalf("extended a run with no extension in the case")
				}
				ext := driftSamples(tc.again...)
				for i := range ext {
					ext[i].ops += tc.samples[len(tc.samples)-1].ops + 150
				}
				return ext
			}
			r := &driftRecorder{TB: t}
			checkLatencyDrift(r, tc.samples, extend)
			if got := len(r.errs) > 0; got != tc.wantErr {
				t.Fatalf("drift reported = %v (%v), want %v", got, r.errs, tc.wantErr)
			}
			if tc.name == "under suspect is not extended" && extended != 0 {
				t.Fatalf("extended %d times under the suspect ratio", extended)
			}
		})
	}
}

// TestSoakRun_ExtensionOpsIsBoundedByOpsDriven pins MEDIUM-1 of the PR review: in
// duration mode cfg.maxOps is 1<<30, and a confirmation extension sized from it
// never ends. The size must follow the operations actually driven.
func TestSoakRun_ExtensionOpsIsBoundedByOpsDriven(t *testing.T) {
	cfg := soakConfig{maxOps: 1 << 30, sampleEvery: 150, duration: 10 * time.Second}
	for _, driven := range []int{1500, 20000, 5_000_000} {
		r := &soakRun{cfg: cfg, ops: driven}
		if got := r.extensionOps(); got > driven {
			t.Fatalf("ops=%d: extension of %d ops exceeds the ops driven", driven, got)
		}
	}
	// The default run keeps exactly the size it had before the fix.
	def := &soakRun{cfg: soakConfig{maxOps: 1500, sampleEvery: 150}, ops: 1500}
	if got := def.extensionOps(); got != 750 {
		t.Fatalf("default run extension = %d ops, want 750", got)
	}
}
