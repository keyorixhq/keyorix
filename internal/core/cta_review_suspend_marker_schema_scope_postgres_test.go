// cta_review_suspend_marker_schema_scope_postgres_test.go — PG-TEST-HYGIENE-1
// item 1: requireSuspendMarkerTrigger must count the fixture's own trigger, not
// the same-named trigger of another schema on the same database (two packages
// sharing one test DB each install it in their own schema).
package core

import "testing"

func TestRequireSuspendMarkerTrigger_IgnoresSameTriggerInAnotherSchema(t *testing.T) {
	first := newCTAReview(t)
	requireSuspendMarkerTrigger(t, first)
	// A second fixture is a second schema on the same database; both now carry
	// trg_secret_nodes_suspend_marker.
	second := newCTAReview(t)
	requireSuspendMarkerTrigger(t, second)
	requireSuspendMarkerTrigger(t, first)
}
