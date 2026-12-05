package http

// soak_latency_drift_test.go -- calibration of the soak's latency oracle
// (checkLatencyDrift) on both sides: a single slow sample must not fail a run,
// a drift that lasts must (#4389).

import (
	"fmt"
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

func driftSamples(ms ...int) []soakSample {
	ss := make([]soakSample, len(ms))
	for i, m := range ms {
		ss[i] = soakSample{ops: i * 150, probeP95: time.Duration(m) * time.Millisecond}
	}
	return ss
}

func TestSoakLatencyDriftOracle_Calibration(t *testing.T) {
	prev := soakLatencyConfirmWait
	soakLatencyConfirmWait = 0
	t.Cleanup(func() { soakLatencyConfirmWait = prev })

	cases := []struct {
		name    string
		samples []soakSample
		// again is what the re-probe after the run reads, in ms; 0 means the run has no
		// re-probe (nil confirm).
		again   int
		wantErr bool
	}{
		// The growth table of queue run 44022419994 (probe p95 in ms at ops 0..1500).
		// Only the last sample was slow: the oracle compared the larger of the last
		// two samples with the larger of the first two and failed at 141 vs 24 ms.
		{name: "one slow last sample, as in the queue run", samples: driftSamples(24, 24, 26, 23, 23, 23, 26, 23, 52, 23, 141)},
		{name: "one slow early sample", samples: driftSamples(141, 24, 26, 23, 23, 23, 26, 23, 24, 23, 24)},
		{name: "flat", samples: driftSamples(24, 24, 24, 24, 24, 24, 24, 24)},
		// A latency that keeps growing is what the oracle is for.
		{name: "sustained growth over the last third", samples: driftSamples(24, 24, 26, 23, 23, 24, 25, 60, 110, 120, 130), wantErr: true},
		{name: "steady climb", samples: driftSamples(20, 30, 45, 60, 80, 100, 120, 140, 160, 180, 200), wantErr: true},
		{name: "too few samples to judge", samples: driftSamples(24, 900, 900)},
		// The http-5 queue run of 2026-12-03 (#5061, Postgres): flat at 4-6 ms for 1050
		// ops, then 66, 24 and 62 ms in the last three samples (11x the early median)
		// while heap, fds, goroutines and db bytes stayed flat. With no re-probe (the
		// oracle as it was) this is reported; once the run is over and the same read is
		// back at 5 ms it was a burst on a shared runner.
		{name: "burst in the last three samples, as in the http-5 queue run", samples: driftSamples(14, 4, 5, 4, 5, 5, 5, 5, 66, 24, 62), wantErr: true},
		{name: "the same burst, back to baseline on re-probe", samples: driftSamples(14, 4, 5, 4, 5, 5, 5, 5, 66, 24, 62), again: 5},
		// A drift that lasts is still there when the load stops.
		{name: "the same table, still slow on every re-probe", samples: driftSamples(14, 4, 5, 4, 5, 5, 5, 5, 66, 24, 62), again: 60, wantErr: true},
		{name: "sustained growth stays reported with a re-probe", samples: driftSamples(24, 24, 26, 23, 23, 24, 25, 60, 110, 120, 130), again: 125, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var confirm func() time.Duration
			probes := 0
			if tc.again > 0 {
				confirm = func() time.Duration { probes++; return time.Duration(tc.again) * time.Millisecond }
			}
			r := &driftRecorder{TB: t}
			checkLatencyDrift(r, tc.samples, confirm)
			if got := len(r.errs) > 0; got != tc.wantErr {
				t.Fatalf("drift reported = %v (%v), want %v", got, r.errs, tc.wantErr)
			}
			if tc.again > 0 && tc.wantErr && probes != soakLatencyConfirmAttempts {
				t.Fatalf("a drift that lasts was re-probed %d times, want %d", probes, soakLatencyConfirmAttempts)
			}
		})
	}
}
