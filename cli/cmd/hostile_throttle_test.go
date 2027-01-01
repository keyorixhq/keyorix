package cmd

// hostile_throttle_test.go -- the CLI hostile fuzz targets (FuzzCLIComplianceForceHostile,
// FuzzMachineTokenHostileServer) judge a 429 as the final answer: the CLI transport would wait
// and repeat it (CLI-RETRY-429-1), which made O5 blame a file replacement on the earlier 429,
// counted the repeats against O8 and made a 429 on every request trip the O2 hang budget.
// These tests pin that the harnesses turn the retry off and that a throttle raises no oracle.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// hfStatus429 is the index of 429 in the hostile status table, plus one (Program.Status is 1-based).
const hfStatus429 = 15

// TestForceHostile_ThrottleIsTheFinalAnswer: 429 on the first request, and on every request,
// on every route: one exchange, the command fails, the sentinel stays, no oracle fires.
func TestForceHostile_ThrottleIsTheFinalAnswer(t *testing.T) {
	for route := range hfRoutes {
		for _, occ := range []int{0, 1} {
			h := runForceHostile(t, hostile.Program{Route: route, Occ: occ, Status: hfStatus429}, nil)
			if n := len(h.Served("api")); n != 1 {
				t.Errorf("route %d occ %d: %d exchanges served, want 1 (the CLI repeated the throttled request)", route, occ, n)
			}
			h.Finish(t.Fatalf)
			h.Close()
		}
	}
}

// TestMachineTokenHostile_ThrottleIsTheFinalAnswer: same for the machine-token commands, which
// share the transport: 429 on any route, first request or every request, is no violation.
func TestMachineTokenHostile_ThrottleIsTheFinalAnswer(t *testing.T) {
	for cmdIndex := range 3 {
		for route := range 5 {
			for _, occ := range []int{0, 1} {
				r := runMachineTokenHostile(t, cmdIndex, hostileMTFold(hostile.Program{Route: route, Occ: occ, Status: hfStatus429}))
				r.h.Finish(t.Fatalf)
				r.h.Close()
			}
		}
	}
}
