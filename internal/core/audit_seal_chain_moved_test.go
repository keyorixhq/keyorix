// audit_seal_chain_moved_test.go — an acceptance or a row repair whose chain
// moved after the plan (INFOSEC-SEAL-FIX-1). accept-loss and repair-row run
// under the exclusive lock, so rows that vanish between the plan and the
// in-chain event are a database writer's doing: sealing over them would lower
// the high-water mark past a loss the operator never confirmed and turn a
// broken trail into a sealed or repaired one.
//
// Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sealChainMovedHook deletes every audit row above keep when the write
// sequence reaches step.
func sealChainMovedHook(e *fcEnv, step string, keep uint) func(string) error {
	return func(s string) error {
		if s != step {
			return nil
		}
		return e.db.Exec("DELETE FROM audit_events WHERE id > ?", keep).Error
	}
}

// sealCrashAt makes the write sequence fail at step.
func sealCrashAt(step string, crash error) func(string) error {
	return func(s string) error {
		if s == step {
			return crash
		}
		return nil
	}
}

// TestAuditSeal_AcceptLoss_ChainMovedAfterPlan_Refused: rows deleted after
// the plan (at the record, or after the in-chain event) make AcceptAuditLoss
// fail, and the trail never reads sealed. The resume case completes an
// acceptance left unfinished after its record: its plan takes the head from
// auditLossResumeCheck, and rows deleted between that plan and the apply are
// refused the same way.
func TestAuditSeal_AcceptLoss_ChainMovedAfterPlan_Refused(t *testing.T) {
	for _, step := range []string{"record", "event"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				resume := sealDeleteRow(t, e, e.c, 3)
				plan, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(resume))
				require.NoError(t, err)
				require.Greater(t, plan.After.HeadID, resume+2, "precondition: rows above the gap to delete")
				e.c.auditSealHook = sealChainMovedHook(e, step, plan.After.HeadID-2)

				_, err = e.c.AcceptAuditLoss(ctx, plan)
				require.Error(t, err, "an acceptance over rows lost after its plan must fail")
				if step == "record" {
					assert.Contains(t, err.Error(), "the audit chain changed since")
				}

				r := sealSettle(t, e, e.restart())
				assert.NotEqual(t, AuditVerifyStatusSealed, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			})
		})
	}
	t.Run("resume", func(t *testing.T) {
		t.Parallel()
		fcRun(t, func(t *testing.T, e *fcEnv) {
			ctx := context.Background()
			fcCertify(t, e)
			resume := sealDeleteRow(t, e, e.c, 3)
			first, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(resume))
			require.NoError(t, err)
			crash := errors.New("crash")
			e.c.auditSealHook = sealCrashAt("record", crash)
			_, err = e.c.AcceptAuditLoss(ctx, first)
			require.ErrorIs(t, err, crash)

			c := e.restart()
			plan, err := sealResumePlan(t, c, sealReq())
			require.NoError(t, err)
			require.True(t, plan.Resume, "precondition: the acceptance resumes")
			require.Greater(t, plan.After.HeadID, resume+2, "precondition: rows above the gap to delete")
			// The plan-to-apply window itself (the resume path has no hook
			// before the pin): remove the head the record names, which the
			// resume walk passed through, and every row above it.
			require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id > ?", plan.After.HeadID-2).Error)

			_, err = c.AcceptAuditLoss(ctx, plan)
			require.Error(t, err, "a resumed acceptance over rows lost after its plan must fail")
			assert.Contains(t, err.Error(), "the audit chain changed since")

			r := sealSettle(t, e, e.restart())
			assert.NotEqual(t, AuditVerifyStatusSealed, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		})
	})
}

// TestRepairRow_ChainMovedAfterRecord_Refused: rows deleted after the repair
// record (or after its in-chain event) make ApplyAuditRowRepair fail, and the
// trail never reads repaired.
func TestRepairRow_ChainMovedAfterRecord_Refused(t *testing.T) {
	for _, step := range []string{"record", "event"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				orig, modified := repairModify(t, e, 4)
				head, err := e.c.storage.MaxAuditEventID(ctx)
				require.NoError(t, err)
				require.Greater(t, head, uint(6), "precondition: rows above the repaired one to delete")
				e.c.auditSealHook = sealChainMovedHook(e, step, head-2)

				_, err = e.c.ApplyAuditRowRepair(ctx, repairReq(orig, modified), repairRestorer(e.db))
				require.Error(t, err, "a repair over rows lost after its record must fail")
				if step == "record" {
					assert.Contains(t, err.Error(), "the audit chain changed since")
				}

				r := sealSettle(t, e, e.restart())
				assert.NotEqual(t, AuditVerifyStatusRepaired, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.NotEqual(t, AuditVerifyStatusSealed, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			})
		})
	}
}

// TestRepairRow_PlannedRepairChainMoved_Refused: the planned repair
// (RepairAuditRows) refuses rows deleted after its record, before the in-chain
// event or after it, and the trail never reads repaired. A fresh plan goes
// through ApplyAuditRowRepair; the resume case completes a repair left
// unfinished after its record, through RepairAuditRows' own resume path.
func TestRepairRow_PlannedRepairChainMoved_Refused(t *testing.T) {
	for _, step := range []string{"row", "event"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				orig, _ := repairModify(t, e, 4)
				plan, err := e.c.PlanAuditRowRepair(ctx, repairPlanReq(orig))
				require.NoError(t, err)
				head, err := e.c.storage.MaxAuditEventID(ctx)
				require.NoError(t, err)
				require.Greater(t, head, uint(6), "precondition: rows above the repaired one to delete")
				e.c.auditSealHook = sealChainMovedHook(e, step, head-2)

				_, err = e.c.RepairAuditRows(ctx, plan, repairStoreRestorer(t, e.c))
				require.Error(t, err, "a repair over rows lost after its record must fail")
				if step == "row" {
					assert.Contains(t, err.Error(), "the audit chain changed since")
				}

				r := sealSettle(t, e, e.restart())
				assert.NotEqual(t, AuditVerifyStatusRepaired, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.NotEqual(t, AuditVerifyStatusSealed, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			})
		})
	}
	t.Run("resume", func(t *testing.T) {
		t.Parallel()
		fcRun(t, func(t *testing.T, e *fcEnv) {
			ctx := context.Background()
			fcCertify(t, e)
			orig, _ := repairModify(t, e, 4)
			first, err := e.c.PlanAuditRowRepair(ctx, repairPlanReq(orig))
			require.NoError(t, err)
			crash := errors.New("crash")
			e.c.auditSealHook = sealCrashAt("record", crash)
			_, err = e.c.RepairAuditRows(ctx, first, repairStoreRestorer(t, e.c))
			require.ErrorIs(t, err, crash)

			c := e.restart()
			req := repairPlanReq(orig)
			unnamed, err := c.PlanAuditRowRepair(ctx, req)
			require.NoError(t, err)
			req.ResumeSeal = unnamed.ResumeDigest
			plan, err := c.PlanAuditRowRepair(ctx, req)
			require.NoError(t, err)
			require.True(t, plan.Resume, "precondition: the planned repair resumes")
			head := plan.seal.After.HeadID
			require.Greater(t, head, uint(6), "precondition: rows above the repaired one to delete")
			c.auditSealHook = sealChainMovedHook(e, "row", head-2)

			_, err = c.RepairAuditRows(ctx, plan, repairStoreRestorer(t, c))
			require.Error(t, err, "a resumed repair over rows lost after its record must fail")
			assert.Contains(t, err.Error(), "the audit chain changed since")

			r := sealSettle(t, e, e.restart())
			assert.NotEqual(t, AuditVerifyStatusRepaired, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			assert.NotEqual(t, AuditVerifyStatusSealed, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		})
	})
}
