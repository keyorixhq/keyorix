package store

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The partial index's predicate and the filter's predicate are the same text
// (the planner matches them), and no other event type is written inline.
func TestPartialIndexedAuditEventTypes_PredicateMatchesIndex(t *testing.T) {
	var found bool
	for _, ix := range AuditListIndexes {
		if ix.Name != "idx_audit_events_deployment_bound" {
			continue
		}
		found = true
		require.Equal(t, "event_type = '"+AuditDeploymentBoundEvent+"'", ix.Where)
		require.Equal(t, ix.Where, auditEventTypeLiteral(AuditDeploymentBoundEvent))
		require.Contains(t, ix.CreateSQL(true), "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_events_deployment_bound ON audit_events (event_type, event_time, id) WHERE event_type = 'system.audit_deployment_bound'")
	}
	require.True(t, found)
	require.Equal(t, map[string]bool{AuditDeploymentBoundEvent: true}, partialIndexedAuditEventTypes)
	for et := range partialIndexedAuditEventTypes {
		require.NotContains(t, et, "'", "an inline event type must not need quoting")
	}
}
