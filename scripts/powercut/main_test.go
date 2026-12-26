package main

import (
	"testing"
	"time"
)

// TestCheckStandardTail: at standard the only loss verify accepts is a tail of
// acknowledged rows, each acknowledged within the window before the cut.
func TestCheckStandardTail(t *testing.T) {
	const cut = int64(10 * time.Second)
	window := 600 * time.Millisecond
	at := func(beforeCut time.Duration) int64 { return cut - int64(beforeCut) }
	acks := []ack{
		{i: 0, ts: at(2 * time.Second)},
		{i: 1, ts: at(time.Second)},
		{i: 2, ts: at(500 * time.Millisecond)},
		{i: 3, ts: at(100 * time.Millisecond)},
	}
	for _, tc := range []struct {
		name        string
		present     []int
		cutoff      int64
		wantMissing int
		wantBad     bool
	}{
		{"nothing lost", []int{0, 1, 2, 3}, cut, 0, false},
		{"tail inside the window", []int{0, 1}, cut, 2, false},
		{"tail reaching past the window", []int{0}, cut, 3, true},
		{"gap: a present row after a missing one", []int{0, 1, 3}, cut, 1, true},
		{"no cutoff: nothing to measure from", []int{0, 1, 2}, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			present := map[int]bool{}
			for _, i := range tc.present {
				present[i] = true
			}
			missing, bad := checkStandardTail(acks, present, tc.cutoff, window)
			if missing != tc.wantMissing || bad != tc.wantBad {
				t.Fatalf("checkStandardTail = (%d, %v), want (%d, %v)", missing, bad, tc.wantMissing, tc.wantBad)
			}
		})
	}
}

// TestCheckNoneMissing: strict accepts no loss at all.
func TestCheckNoneMissing(t *testing.T) {
	acks := []ack{{i: 0, ts: 1}, {i: 1, ts: 2}}
	if missing, bad := checkNoneMissing(acks, map[int]bool{0: true, 1: true}); missing != 0 || bad {
		t.Fatalf("all present: got (%d, %v)", missing, bad)
	}
	if missing, bad := checkNoneMissing(acks, map[int]bool{0: true}); missing != 1 || !bad {
		t.Fatalf("one missing: got (%d, %v)", missing, bad)
	}
}
