package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

// TestPurgeAuditLogsHandler_RestartUnfinished_Conflict: the core's refusal of
// a purge while a segment restart is unfinished (ADR-134 §10.2 row 19) is a
// 409 naming the --resume-seal digest, not a 500 with the generic message. The
// refusal itself is tested in internal/core
// (TestRestart_PurgeWhileUnfinished_Refused) and server/admin.
func TestPurgeAuditLogsHandler_RestartUnfinished_Conflict(t *testing.T) {
	const digest = "3333333333333333333333333333333333333333333333333333333333333333"
	err := fmt.Errorf("%w: audit log purge refused: segment restart #1 is unfinished: run admin audit restart-chain --resume-seal %s first",
		core.ErrAuditRestartUnfinished, digest)
	w := httptest.NewRecorder()
	writePurgeAuditLogsError(w, err)
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), "--resume-seal "+digest)

	w = httptest.NewRecorder()
	writePurgeAuditLogsError(w, fmt.Errorf("audit log purge: check for an unfinished segment restart: %w", assert.AnError))
	assert.Equal(t, http.StatusInternalServerError, w.Code, "a failed check is a fault, not a refusal")
	assert.NotContains(t, w.Body.String(), assert.AnError.Error(), "storage detail stays in the server log")
}
