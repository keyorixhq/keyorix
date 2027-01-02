package core

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The start-up marker read (auditDeploymentMarkerProblem) is served by the
// partial index store declares for store.AuditDeploymentBoundEvent only while
// the two constants agree; renaming the event here without store would walk
// the whole trail on every start again (EDGE-BOOT-FIX-1).
func TestAuditDeploymentBoundEvent_MatchesItsStoreIndex(t *testing.T) {
	require.Equal(t, store.AuditDeploymentBoundEvent, auditDeploymentBoundEvent)
}
