package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

// TestPurgeAuditLogsHandler_OlderReplica_Conflict: the core's refusal of a purge
// while an older replica is live (#6330) is a 409 naming that replica, not a 500
// with the generic message; an unreadable registry stays a 500 and leaks no
// storage detail. The refusal itself is tested in internal/core
// (TestPurgeAuditLogs_RefusedWhileOlderReplicaLive).
func TestPurgeAuditLogsHandler_OlderReplica_Conflict(t *testing.T) {
	err := fmt.Errorf("%w: audit log purge refused: abc123 (build v0.97.0, schema epoch 21, last seen 2027-01-02T10:00:00Z) older than this replica (build v1.0.0, schema epoch 22); stop or upgrade it, then retry once it has been silent for 1m0s",
		core.ErrOlderReplicaLive)
	w := httptest.NewRecorder()
	writePurgeAuditLogsError(w, err)
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), "ConflictError")
	assert.Contains(t, w.Body.String(), "an older replica is running")
	assert.Contains(t, w.Body.String(), "abc123")

	w = httptest.NewRecorder()
	writePurgeAuditLogsError(w, fmt.Errorf("audit log purge refused: cannot read the replica registry: %w", assert.AnError))
	assert.Equal(t, http.StatusInternalServerError, w.Code, "an unreadable registry is a fault, not a finding")
	assert.NotContains(t, w.Body.String(), assert.AnError.Error(), "storage detail stays in the server log")
}
