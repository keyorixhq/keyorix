package faultops

import "testing"

// TestShareSelfAndBreakGlassReviewOpsFaultSweep drives the ops of
// ops_share_self_and_break_glass_review_test.go through every injected storage fault:
// a review is never left without its break_glass.reviewed row, and a self-removal never
// leaves the share deleted with no record (written or queued) of it.
func TestShareSelfAndBreakGlassReviewOpsFaultSweep(t *testing.T) {
	sweepOpsNoPartialCommit(t, restSelfShareDeleteKey, restBreakGlassReviewKey)
}
