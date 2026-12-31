package vaultsource_test

import (
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/hostile"
)

// TestLogicalResolutions_RetriesAreNotCacheMisses pins the F2 oracle's counting rule: a 429/503
// answer that RetryTransport re-sends is part of one lookup, a second answered lookup is a miss.
func TestLogicalResolutions_RetriesAreNotCacheMisses(t *testing.T) {
	st := func(codes ...int) []hostile.Served {
		var out []hostile.Served
		for i, c := range codes {
			out = append(out, hostile.Served{Route: "mount", N: i + 1, Status: c})
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		codes []int
		want  int
	}{
		{"none", nil, 0},
		{"one 200", []int{200}, 1},
		{"503 then 200 is one lookup", []int{503, 200}, 1},
		{"429 then 200 is one lookup", []int{429, 200}, 1},
		{"429 and 503 then 200 is one lookup", []int{429, 503, 200}, 1},
		{"two 200s is a cache miss", []int{200, 200}, 2},
		{"200 then 503 then 200 is a cache miss", []int{200, 503, 200}, 2},
		{"500 is not retried, so it counts", []int{500, 200}, 2},
	} {
		if got := logicalResolutions(st(tc.codes...)); got != tc.want {
			t.Errorf("%s: logicalResolutions(%v) = %d, want %d", tc.name, tc.codes, got, tc.want)
		}
	}
}
