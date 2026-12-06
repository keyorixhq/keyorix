// audit_seal_repair_plan_test.go — the checks `admin audit repair-row` runs
// before it writes and the completion of an unfinished repair
// (audit_seal_repair_plan.go; ADR draft
// docs/adr-draft-audit-modified-row-repair.md §5.2-5.3, #4824). The row is
// written back by the local store's RestoreAuditEventRow, the restorer the
// command passes. Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on
// PostgreSQL.
package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// repairPlanReq is the request the command builds from --modified-id and an
// --original copy holding originals.
func repairPlanReq(originals ...*models.AuditEvent) AuditRowRepairRequest {
	req := AuditRowRepairRequest{Originals: map[uint]*models.AuditEvent{}, Source: "JSON row export test.json", SourceDigest: repairSourceDigest,
		Hash: store.ComputeAuditEntryHash, Operator: "ops-oncall", Approver: "sec-officer", OSUser: "keyorix", Reason: "INC-77: description rewritten",
		Evidence: sealEvidence}
	for _, o := range originals {
		c := *o
		req.IDs = append(req.IDs, o.ID)
		req.Originals[o.ID] = &c
	}
	return req
}

// repairStoreRestorer is c's store row writer (not on the storage interface).
func repairStoreRestorer(t *testing.T, c *KeyorixCore) AuditRowRestorer {
	t.Helper()
	w, ok := c.storage.(interface {
		RestoreAuditEventRow(ctx context.Context, original *models.AuditEvent) error
	})
	require.True(t, ok, "the local store writes an audit row back")
	return w.RestoreAuditEventRow
}

func repairRefusedPlan(t *testing.T, c *KeyorixCore, req AuditRowRepairRequest, want string) {
	t.Helper()
	before := sealWriteState(t, c)
	_, err := c.PlanAuditRowRepair(context.Background(), req)
	require.ErrorIs(t, err, ErrAuditRowRepairRefused)
	assert.Contains(t, err.Error(), want)
	assert.Equal(t, before, sealWriteState(t, c), "a refused plan wrote something")
}

// repairApply plans and writes req and checks the chain reads repaired.
func repairApply(t *testing.T, e *fcEnv, req AuditRowRepairRequest) *AuditRowRepairPlan {
	t.Helper()
	plan, err := e.c.PlanAuditRowRepair(context.Background(), req)
	require.NoError(t, err)
	_, err = e.c.RepairAuditRows(context.Background(), plan, repairStoreRestorer(t, e.c))
	require.NoError(t, err)
	r := sealSettle(t, e, e.restart())
	assert.Equal(t, AuditVerifyStatusRepaired, r.Status, "%s %s", r.Reason, r.NotProvenReason)
	return plan
}

// TestRepairRow_Plan_ProvenOriginal_RepairedNeverValid: the plan names the
// certified hash and its pin, shows the changed field side by side and says
// REPAIRED, never VALID; the store writer puts the original back.
func TestRepairRow_Plan_ProvenOriginal_RepairedNeverValid(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, _ := repairModify(t, e, 4)
		plan := repairApply(t, e, repairPlanReq(orig))
		require.Len(t, plan.Rows, 1)
		r := plan.Rows[0]
		assert.Equal(t, orig.EntryHash, r.CertifiedHash)
		assert.Contains(t, r.PinSource, "signed")
		text := strings.Join(plan.Describe(), "\n")
		for _, want := range []string{orig.EntryHash, "description", `"forged by a database writer"`, `"` + orig.Description + `"`, "REPAIRED", "never VALID", repairSourceDigest} {
			assert.Contains(t, text, want)
		}
		assert.Equal(t, orig.Description, repairRowOf(t, e.db, 4).Description)
		assert.Equal(t, int64(1), countEvents(t, e.db, auditRepairEvent))
	})
}

func TestRepairRow_OriginalHashMismatch_Refused(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, _ := repairModify(t, e, 4)
		other := *orig
		other.Description += "."
		repairRefusedPlan(t, e.c, repairPlanReq(&other), "this copy is not the original either")
		missing := repairPlanReq(orig)
		missing.IDs = []uint{4, 5}
		repairRefusedPlan(t, e.c, missing, "holds no audit event #5")
	})
}

// TestRepairRow_Unpinned_Refused: a row after every signed artifact has no
// proven original hash (ADR requirement 3).
func TestRepairRow_Unpinned_Refused(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		logIncrEvents(t, e.c, e.clk, 2)
		head, err := e.c.storage.MaxAuditEventID(context.Background())
		require.NoError(t, err)
		orig, _ := repairModify(t, e, head)
		repairRefusedPlan(t, e.c, repairPlanReq(orig), "its original hash cannot be proven")
	})
}

// TestRepairRow_RehashedRewrite_PinFromNextRow: a row rewritten with a
// recomputed hash breaks the next row's link; its certified hash comes from
// that row's prev_hash under a pin further up.
func TestRepairRow_RehashedRewrite_PinFromNextRow(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		id := repairUnpinnedRow(t, e.c)
		orig := repairRowOf(t, e.db, id)
		forged := *orig
		forged.Description = "rewritten and rehashed"
		forged.EntryHash = store.ComputeAuditEntryHash(&forged, forged.PrevHash)
		require.NoError(t, e.db.Exec("UPDATE audit_events SET description = ?, entry_hash = ? WHERE id = ?", forged.Description, forged.EntryHash, id).Error)
		v, err := e.c.VerifyAuditChain(context.Background())
		require.NoError(t, err)
		require.False(t, v.Valid)
		require.Equal(t, id+1, *v.FirstBrokenID, "precondition: the next row's link breaks: %s", v.Reason)

		plan := repairApply(t, e, repairPlanReq(orig))
		assert.Equal(t, orig.EntryHash, plan.Rows[0].CertifiedHash)
		assert.Contains(t, plan.Rows[0].PinSource, fmt.Sprintf("audit event #%d's prev_hash links to it", id+1))
		assert.Equal(t, orig.EntryHash, repairRowOf(t, e.db, id).EntryHash)
	})
}

// repairUnpinnedRow is a row (#2-#8) that no signed artifact pins directly.
func repairUnpinnedRow(t *testing.T, c *KeyorixCore) uint {
	t.Helper()
	ctx := context.Background()
	f, err := c.auditLossPreflight(ctx)
	require.NoError(t, err)
	pins, err := c.auditLossPins(ctx, f, &AuditLossPlan{})
	require.NoError(t, err)
	for id := uint(2); id < 9; id++ {
		if !slices.ContainsFunc(pins, func(p auditLossPin) bool { return p.ID == id }) {
			return id
		}
	}
	t.Fatal("precondition: an unpinned row among #2-#8")
	return 0
}

// TestRepairRow_ControlEvent_Refused: audit control evidence (system.audit_*)
// is never repaired, whether the row or the original carries the type.
func TestRepairRow_ControlEvent_Refused(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, _ := repairModify(t, e, 4)
		require.NoError(t, e.db.Exec("UPDATE audit_events SET event_type = ? WHERE id = 4", "system.audit_marker_forged").Error)
		repairRefusedPlan(t, e.c, repairPlanReq(orig), "audit control evidence")
		ctl := *orig
		ctl.EventType = auditKeyTransitionEvent
		require.NoError(t, e.db.Exec("UPDATE audit_events SET event_type = ? WHERE id = 4", "forged").Error)
		repairRefusedPlan(t, e.c, repairPlanReq(&ctl), "audit control evidence")
	})
}

// TestRepairRow_InsideEarlierSeal_Refused: the rows on either edge of an
// accepted gap are pinned by that seal; a repair does not reach them.
func TestRepairRow_InsideEarlierSeal_Refused(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		resume := sealDeleteRow(t, e, e.c, 3)
		sealAccept(t, e.c, sealReq(resume))
		for _, id := range []uint{2, resume} {
			orig, _ := repairModify(t, e, id)
			repairRefusedPlan(t, e.c, repairPlanReq(orig), "inside or on the edge of the loss seal #1")
			require.NoError(t, repairStoreRestorer(t, e.c)(context.Background(), orig))
		}
	})
}

// TestRepairRow_UnnamedSecondBreak_Refused: with only one of two modified rows
// named the walk with the original still breaks at the other; naming both
// repairs both (repeatable --modified-id).
func TestRepairRow_UnnamedSecondBreak_Refused(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		o3, _ := repairModify(t, e, 3)
		o6, _ := repairModify(t, e, 6)
		repairRefusedPlan(t, e.c, repairPlanReq(o3), "still breaks at audit event #6")
		repairRefusedPlan(t, e.c, repairPlanReq(o6), "before the first row named (#6)")
		plan := repairApply(t, e, repairPlanReq(o6, o3))
		assert.Equal(t, []uint{3, 6}, []uint{plan.Rows[0].ID, plan.Rows[1].ID})
	})
}

func TestRepairRow_AlreadyRepaired_Refused(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, _ := repairModify(t, e, 4)
		repairApply(t, e, repairPlanReq(orig))
		again, _ := repairModify(t, e, 4)
		repairRefusedPlan(t, e.c, repairPlanReq(again), "repaired by seal #1")
	})
}

func TestRepairRow_SameNameForBoth_Refused_Plan(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		orig, _ := repairModify(t, e, 4)
		req := repairPlanReq(orig)
		req.Approver = " OPS-oncall "
		repairRefusedPlan(t, e.c, req, "two different people")
	})
}

// TestRepairRow_CrashAtEachStep_ReadsBrokenThenResumes: a repair stopped after
// any of its writes (ADR §5.3) reads broken until a re-run completes it, and
// only with --resume-seal naming the record; accept-loss refuses to complete
// it; a resume before the row was restored needs the same original copy.
func TestRepairRow_CrashAtEachStep_ReadsBrokenThenResumes(t *testing.T) {
	for _, step := range []string{"record", "row", "event", "checkpoint", "high-water"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				orig, _ := repairModify(t, e, 4)
				plan, err := e.c.PlanAuditRowRepair(ctx, repairPlanReq(orig))
				require.NoError(t, err)
				crash := errors.New("crash")
				e.c.auditSealHook = func(s string) error {
					if s == step {
						return crash
					}
					return nil
				}
				_, err = e.c.RepairAuditRows(ctx, plan, repairStoreRestorer(t, e.c))
				require.ErrorIs(t, err, crash)

				c := e.restart()
				if step == "high-water" {
					assert.Equal(t, AuditVerifyStatusBroken, incrVerify(t, c).Status, "the state is behind the record")
				} else {
					assertBroken(t, e, c)
				}
				_, err = c.PlanAuditLossAcceptance(ctx, sealReq())
				require.ErrorIs(t, err, ErrAuditLossRefused)
				assert.Contains(t, err.Error(), "row repair that did not finish")

				if step == "record" {
					noCopy := repairPlanReq()
					repairRefusedPlan(t, c, noCopy, "pass the original copy")
					wrong := repairPlanReq(orig)
					wrong.SourceDigest = strings.Repeat("ab", 32)
					repairRefusedPlan(t, c, wrong, "pass the copy the record names")
				}
				req := repairPlanReq(orig)
				if step != "record" {
					req = repairPlanReq()
				}
				again, err := c.PlanAuditRowRepair(ctx, req)
				require.NoError(t, err, "a re-run resumes")
				require.True(t, again.Resume)
				assert.Equal(t, step != "record", again.Rows[0].Restored)
				assert.Contains(t, strings.Join(again.Describe(), "\n"), "--resume-seal "+again.ResumeDigest)
				before := sealWriteState(t, c)
				_, err = c.RepairAuditRows(ctx, again, repairStoreRestorer(t, c))
				require.ErrorIs(t, err, ErrAuditRowRepairRefused, "no write without --resume-seal")
				assert.Equal(t, before, sealWriteState(t, c))

				bad := req
				bad.ResumeSeal = strings.Repeat("0", 64)
				repairRefusedPlan(t, c, bad, "does not name the unfinished repair seal #1")
				req.ResumeSeal = again.ResumeDigest
				named, err := c.PlanAuditRowRepair(ctx, req)
				require.NoError(t, err)
				_, err = c.RepairAuditRows(ctx, named, repairStoreRestorer(t, c))
				require.NoError(t, err)

				r := sealSettle(t, e, e.restart())
				assert.Equal(t, AuditVerifyStatusRepaired, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.Equal(t, int64(1), countEvents(t, e.db, auditRepairEvent), "one in-chain event")
				assert.Equal(t, orig.Description, repairRowOf(t, e.db, 4).Description)
				c3 := e.restart()
				logIncrEvents(t, c3, e.clk, 2)
				_, written, err := c3.WriteAuditCheckpoint(ctx)
				require.NoError(t, err)
				assert.True(t, written, "checkpoints resume")
			})
		})
	}
}

// TestRepairRow_ConsecutiveRows: two modified rows next to each other, one
// rewritten with a recomputed hash: the walk with the originals links the
// first original straight to the second.
func TestRepairRow_ConsecutiveRows(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		o4, _ := repairModify(t, e, 4)
		o5 := repairRowOf(t, e.db, 5)
		forged := *o5
		forged.Description = "rewritten and rehashed"
		forged.EntryHash = store.ComputeAuditEntryHash(&forged, forged.PrevHash)
		require.NoError(t, e.db.Exec("UPDATE audit_events SET description = ?, entry_hash = ? WHERE id = 5", forged.Description, forged.EntryHash).Error)
		repairRefusedPlan(t, e.c, repairPlanReq(o4), "still breaks at audit event #6")
		plan := repairApply(t, e, repairPlanReq(o4, o5))
		require.Len(t, plan.Rows, 2)
		assert.Equal(t, o4.EntryHash, plan.Rows[0].CertifiedHash)
		assert.Equal(t, o5.EntryHash, plan.Rows[1].CertifiedHash)
		assert.Equal(t, o5.Description, repairRowOf(t, e.db, 5).Description)
	})
}
