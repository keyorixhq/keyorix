package cmd

// compliance_force_hostile_retry_test.go -- FuzzCLIComplianceForceHostile judges a 429 as the
// final answer: the CLI transport would wait and repeat it (CLI-RETRY-429-1), which made O5 blame
// a file replacement on the earlier 429 and made a 429 on every request trip the O2 hang budget.
// These tests pin that the harness turns the retry off and that a throttle leaves the file alone.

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
