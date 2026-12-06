// audit_seal_repair_unproven_column_plan_test.go — what the repair-row plan
// says about a column the entry hash does not cover (#5203 review B1; the
// write side is audit_seal_repair_unproven_column_test.go).
package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRepairRow_MachineIdentityFromCopy_PlanSaysKept: the plan's original
// carries the current machine_identity_id, does not show it as restored, and
// says the copy's value was not applied and why.
func TestRepairRow_MachineIdentityFromCopy_PlanSaysKept(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		_, copied := repairMachineIdentityCopy(t, e)
		plan, err := e.c.PlanAuditRowRepair(context.Background(), repairPlanReq(copied))
		require.NoError(t, err)
		require.Len(t, plan.Rows, 1)
		r := plan.Rows[0]
		assert.Nil(t, r.Original.MachineIdentityID, "the plan's original carries the current, not the copy's, machine_identity_id")
		assert.Equal(t, []AuditRowFieldDiff{{Field: "machine_identity_id", Current: "null", Original: "999"}}, r.Kept)
		for _, d := range r.Fields {
			assert.NotEqual(t, "machine_identity_id", d.Field, "machine_identity_id is not shown as restored")
		}
		text := strings.Join(plan.Describe(), "\n")
		assert.Contains(t, text, "machine_identity_id  kept null: the copy holds 999, but the entry hash does not cover it")
	})
}
