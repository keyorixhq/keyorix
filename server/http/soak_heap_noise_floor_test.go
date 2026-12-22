package http

import (
	"testing"
)

// recordingTB captures Errorf so the verdict of an oracle can be asserted.
type recordingTB struct {
	testing.TB
	errs int
}

func (r *recordingTB) Helper()               {}
func (r *recordingTB) Logf(string, ...any)   {}
func (r *recordingTB) Errorf(string, ...any) { r.errs++ }

// liveSamples builds samples every opsStep ops starting at op first.
func liveSamples(first, opsStep int, heap ...uint64) []soakSample {
	out := make([]soakSample, len(heap))
	for i, h := range heap {
		out[i] = soakSample{ops: first + i*opsStep, heapLive: h}
	}
	return out
}

// linearLive is a default run (11 samples every 150 ops from op first) whose live
// heap grows bytesPerOp, plus step bytes on the last sample.
func linearLive(first int, bytesPerOp, step uint64) []soakSample {
	heap := make([]uint64, 11)
	for i := range heap {
		heap[i] = 8<<20 + uint64(first+i*150)*bytesPerOp
	}
	heap[len(heap)-1] += step
	return liveSamples(first, 150, heap...)
}

func liveVerdict(t *testing.T, samples []soakSample, extend func() []soakSample) int {
	t.Helper()
	rec := &recordingTB{TB: t}
	checkLiveHeap(rec, "heap-live/test", samples, extend)
	return rec.errs
}

// The heap rows of merge-queue failures, used as the live heap (the real live heap
// moves less than HeapInuse, so this is the harder case): 51026765738 (sqlite,
// 2026-12-22, flat then +3.2 MB on the last sample) and the #4389 pair 44219784208
// (postgres) and 44233643310 (sqlite). Their second-half rate is over the limit
// (655-746 B/op: HeapInuse moves in whole spans), so only the confirmation keeps
// them green: it extends the run and the extension is as flat as the run was.
func TestSoakHeapOracle_NoiseOfTheRealFailuresIsNotALeak(t *testing.T) {
	cases := map[string][]uint64{
		"sqlite-51026765738":   {180854784, 181370880, 179978240, 179388416, 175955968, 175267840, 175325184, 175464448, 175521792, 175112192, 178348032},
		"postgres-44219784208": {146300928, 146644992, 144695296, 144515072, 144490496, 144564224, 144654336, 144670720, 144769024, 144941056, 145350656},
		"sqlite-44233643310":   {76824576, 78815232, 76881920, 75186176, 73515008, 70377472, 70139904, 70451200, 70557696, 70688768, 70787072},
	}
	for name, heap := range cases {
		t.Run(name, func(t *testing.T) {
			samples := liveSamples(0, 150, heap...)
			last := heap[len(heap)-1]
			flat := func() []soakSample {
				return liveSamples(1500, 150, last, last-40<<10, last+30<<10, last-20<<10, last+10<<10, last)
			}
			if got := liveVerdict(t, samples, flat); got != 0 {
				t.Fatalf("noise with a flat extension reported as a leak")
			}
			// Without the confirmation the same rows are a violation: the test is not vacuous.
			if got := liveVerdict(t, samples, nil); got != 1 {
				t.Fatalf("expected the unconfirmed check to flag the real failing rows, got %d", got)
			}
		})
	}
}

// One sample that jumps does not move the Theil-Sen rate: the 12-22 failure shape
// (+3.2 MB on the last sample) on top of the secret-cache fill a healthy run shows
// (~140 B/op, see CALIBRATION) stays under the limit without any confirmation.
func TestSoakHeapOracle_OneJumpIsNotARate(t *testing.T) {
	if got := liveVerdict(t, linearLive(0, 140, 3200<<10), nil); got != 0 {
		t.Fatalf("a single +3.2 MB sample was reported as a leak")
	}
}

// Pins the limit from both sides and both stages: a leak just over the limit
// that persists is reported; the same rate that stops in the extension is not;
// a rate just under the limit is never extended.
func TestSoakHeapOracle_LimitBoundary(t *testing.T) {
	over := uint64(soakMaxLiveHeapBytesPerOp + 20)
	under := uint64(soakMaxLiveHeapBytesPerOp - 20)
	extended := 0
	persists := func() []soakSample { extended++; return linearLive(1500, over, 0)[:6] }
	stops := func() []soakSample {
		extended++
		top := uint64(8<<20 + 1500*over)
		return liveSamples(1500, 150, top, top, top, top, top, top)
	}
	if got := liveVerdict(t, linearLive(0, over, 0), persists); got != 1 {
		t.Fatalf("%d B/op leak that persists: want 1 violation, got %d", over, got)
	}
	if got := liveVerdict(t, linearLive(0, over, 0), stops); got != 0 {
		t.Fatalf("%d B/op rise that stops in the extension: want no violation, got %d", over, got)
	}
	extended = 0
	if got := liveVerdict(t, linearLive(0, under, 0), persists); got != 0 || extended != 0 {
		t.Fatalf("%d B/op: want no violation and no extension, got %d violations, %d extensions", under, got, extended)
	}
}

// The planted heap defect of SOAK-FLAKE-1 (200 bytes kept per request) on top of
// the cache fill, as the oracle sees it: ~140 + ~230 B/op.
func TestSoakHeapOracle_PlantedLeakFails(t *testing.T) {
	persists := func() []soakSample { return linearLive(1500, 370, 0)[:6] }
	if got := liveVerdict(t, linearLive(0, 370, 0), persists); got != 1 {
		t.Fatalf("planted 370 B/op leak: want 1 violation, got %d", got)
	}
}
