package handlers

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

// GET /audit/verify for a repaired chain (internal/core/audit_seal_repair.go)
// carries the repair text in state_reason and a non-empty reason, like sealed:
// not valid, no broken row.
func TestAuditVerifyResponse_RepairedCarriesStateReasonAndReason(t *testing.T) {
	const text = "the audit chain is repaired: audit event #18 was restored to its certified original"
	resp := auditVerifyResponse(&core.AuditVerifyReport{Status: core.AuditVerifyStatusRepaired, Mode: core.AuditVerifyModeFull, StateReason: text})
	assert.Equal(t, "repaired", resp["status"])
	assert.Equal(t, false, resp["valid"])
	assert.Equal(t, text, resp["state_reason"])
	assert.Equal(t, text, resp["reason"])
	assert.NotContains(t, resp, "first_broken_id")

	resp = auditVerifyResponse(&core.AuditVerifyReport{Status: core.AuditVerifyStatusRepaired, Mode: core.AuditVerifyModeFull})
	assert.Equal(t, auditRepairedFallbackReason, resp["reason"], "never an empty reason")
}
