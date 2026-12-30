package handlers

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

// GET /audit/verify for a restarted chain (ADR-134) carries the restart text
// in reason as well as state_reason (#4230: a client that renders reason never
// prints an empty one, #6100): not valid, no broken row.
func TestAuditVerifyResponse_RestartedCarriesStateReasonAndReason(t *testing.T) {
	const text = "the audit chain was restarted: 1 segment restart(s)"
	resp := auditVerifyResponse(&core.AuditVerifyReport{Status: core.AuditVerifyStatusRestarted, Mode: core.AuditVerifyModeFull, StateReason: text})
	assert.Equal(t, "restarted", resp["status"])
	assert.Equal(t, false, resp["valid"])
	assert.Equal(t, text, resp["state_reason"])
	assert.Equal(t, text, resp["reason"])
	assert.NotContains(t, resp, "first_broken_id")

	resp = auditVerifyResponse(&core.AuditVerifyReport{Status: core.AuditVerifyStatusRestarted, Mode: core.AuditVerifyModeFull})
	reason, _ := resp["reason"].(string)
	assert.Contains(t, reason, "restarted", "never an empty reason")
}
