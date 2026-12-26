// audit_seal_repair_unproven_column_plan_test.go — what the repair-row plan
// says about a column the entry hash does not cover (#5203 review B1; the
// write side is audit_seal_repair_unproven_column_test.go). Only a legacy
// (NULL hash_version) original has such a column since AUDIT-HASH-V3-1, and
// every append writes version 3, so the row is built here rather than logged.
package core

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestRepairRow_MachineIdentityFromCopy_PlanSaysKept: the plan's original
// carries the current machine_identity_id, and the plan says the copy's value
// was not applied and why.
func TestRepairRow_MachineIdentityFromCopy_PlanSaysKept(t *testing.T) {
	forged := uint(999)
	row := &models.AuditEvent{ID: 4, EntryHash: "modified"}
	o := &models.AuditEvent{ID: 4, MachineIdentityID: &forged}
	kept := keepUnprovenColumns(o, row)
	assert.Nil(t, o.MachineIdentityID, "the plan's original carries the current, not the copy's, machine_identity_id")
	assert.Equal(t, []AuditRowFieldDiff{{Field: "machine_identity_id", Current: "null", Original: "999"}}, kept)

	plan := &AuditRowRepairPlan{Seq: 1, Rows: []AuditRowRepairPlanRow{{ID: 4, CertifiedHash: "certified", Modified: row, Original: o, Kept: kept}}}
	text := strings.Join(plan.Describe(), "\n")
	assert.Contains(t, text, "machine_identity_id  kept null: the copy holds 999, but the entry hash does not cover it")
}
