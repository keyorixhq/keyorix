// audit_seal_repair_unproven_column_test.go — repair-row never writes a
// column the entry hash does not cover from the --original copy (#5203 review
// B1): machine_identity_id is not hashed (store.ComputeAuditEntryHash), so a
// copy whose hashed columns match proves nothing about it. Runs on SQLite and,
// with KEYORIX_TEST_PG_DSN, on PostgreSQL.
package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRepairRow_MachineIdentityFromCopy_NotWritten: a copy with the right
// hashed columns and a different machine_identity_id passes the hash proof;
// the row keeps its current machine_identity_id, the plan says the copy's
// value was not applied and why, and the store writer itself never writes
// the column.
func TestRepairRow_MachineIdentityFromCopy_NotWritten(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, modified := repairModify(t, e, 4)
		require.Nil(t, modified.MachineIdentityID, "precondition: row #4 has no machine identity")
		copied := *orig
		forged := uint(999)
		copied.MachineIdentityID = &forged

		plan := repairApply(t, e, repairPlanReq(&copied))
		require.Len(t, plan.Rows, 1)
		r := plan.Rows[0]
		assert.Nil(t, r.Original.MachineIdentityID, "the plan's original carries the current, not the copy's, machine_identity_id")
		assert.Equal(t, []AuditRowFieldDiff{{Field: "machine_identity_id", Current: "null", Original: "999"}}, r.Kept)
		for _, d := range r.Fields {
			assert.NotEqual(t, "machine_identity_id", d.Field, "machine_identity_id is not shown as restored")
		}
		text := strings.Join(plan.Describe(), "\n")
		assert.Contains(t, text, "machine_identity_id  kept null: the copy holds 999, but the entry hash does not cover it")

		got := repairRowOf(t, e.db, 4)
		assert.Nil(t, got.MachineIdentityID, "machine_identity_id was written from the unproven copy")
		assert.Equal(t, orig.Description, got.Description)
		assert.Equal(t, orig.EntryHash, got.EntryHash)

		// The store writer on its own: a restore that carries a
		// machine_identity_id leaves the column as it is.
		require.NoError(t, repairStoreRestorer(t, e.c)(context.Background(), &copied))
		assert.Nil(t, repairRowOf(t, e.db, 4).MachineIdentityID, "RestoreAuditEventRow wrote machine_identity_id")
	})
}
