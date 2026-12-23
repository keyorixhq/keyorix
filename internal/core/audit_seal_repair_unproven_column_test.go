// audit_seal_repair_unproven_column_test.go — repair-row never writes a
// column the entry hash does not cover from the --original copy (#5203 review
// B1). machine_identity_id is outside the hash on a legacy (NULL hash_version)
// row, so a copy whose hashed columns match proves nothing about it there; on
// a hash version 3 row the hash covers it (AUDIT-HASH-V3-1), so a forged copy
// fails the proof and a changed value is restored from a proven copy. Runs on
// SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestRepairRow_MachineIdentityFromCopy_RefusedOnV3: a copy with the right
// other columns and a different machine_identity_id does not recompute to the
// certified hash of a version 3 row.
func TestRepairRow_MachineIdentityFromCopy_RefusedOnV3(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, modified := repairModify(t, e, 4)
		require.NotNil(t, orig.HashVersion, "precondition: row #4 is versioned")
		require.Nil(t, modified.MachineIdentityID, "precondition: row #4 has no machine identity")
		c := *orig
		forged := uint(999)
		c.MachineIdentityID = &forged
		_, err := e.c.PlanAuditRowRepair(context.Background(), repairPlanReq(&c))
		require.ErrorIs(t, err, ErrAuditRowRepairRefused)
		assert.Contains(t, err.Error(), "recomputes to")
	})
}

// TestRepairRow_MachineIdentityChanged_RestoredOnV3: a version 3 row whose
// machine_identity_id was changed is repaired from its proven original, the
// column included.
func TestRepairRow_MachineIdentityChanged_RestoredOnV3(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig := repairRowOf(t, e.db, 4)
		require.NoError(t, e.db.Exec("UPDATE audit_events SET machine_identity_id = 77 WHERE id = 4").Error)
		repairApply(t, e, repairPlanReq(orig))

		got := repairRowOf(t, e.db, 4)
		assert.Nil(t, got.MachineIdentityID, "the proven original's machine_identity_id was not restored")
		assert.Equal(t, orig.EntryHash, got.EntryHash)
	})
}

// TestRepairRow_KeepUnprovenColumns_LegacyOnly: on a legacy original the copy's
// machine_identity_id is replaced by the current row's and reported; on a
// versioned original it is kept.
func TestRepairRow_KeepUnprovenColumns_LegacyOnly(t *testing.T) {
	cur, forged, v3 := uint(5), uint(999), int16(3)
	row := &models.AuditEvent{ID: 4, MachineIdentityID: &cur}

	legacy := &models.AuditEvent{ID: 4, MachineIdentityID: &forged}
	diffs := keepUnprovenColumns(legacy, row)
	assert.Equal(t, &cur, legacy.MachineIdentityID)
	assert.Equal(t, []AuditRowFieldDiff{{Field: "machine_identity_id", Current: "5", Original: "999"}}, diffs)

	versioned := &models.AuditEvent{ID: 4, MachineIdentityID: &forged, HashVersion: &v3}
	assert.Empty(t, keepUnprovenColumns(versioned, row))
	assert.Equal(t, &forged, versioned.MachineIdentityID)
}

// TestRepairRow_StoreWriter_LegacyMachineIdentityNotWritten: the store writer
// on its own leaves machine_identity_id as it is for a legacy original.
func TestRepairRow_StoreWriter_LegacyMachineIdentityNotWritten(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		c := *repairRowOf(t, e.db, 4)
		forged := uint(999)
		c.MachineIdentityID, c.HashVersion = &forged, nil
		require.NoError(t, repairStoreRestorer(t, e.c)(context.Background(), &c))
		assert.Nil(t, repairRowOf(t, e.db, 4).MachineIdentityID, "RestoreAuditEventRow wrote machine_identity_id")
	})
}
