// audit_seal_resume_appended_test.go — a resumed accept-loss over a chain that
// grew after its plan (CHANGEPW-OUTCOME-1 item 2). The apply pinned only the
// planned head's id and hash, so rows appended above it passed, and the re-seal
// certified rows no check of the resume plan had read.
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

// sealUnfinishedAt plans an acceptance of one deleted row, stops its apply at
// step and returns a fresh core over the unfinished seal.
func sealUnfinishedAt(t *testing.T, e *fcEnv, step string) *KeyorixCore {
	t.Helper()
	ctx := context.Background()
	fcCertify(t, e)
	resume := sealDeleteRow(t, e, e.c, 3)
	first, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(resume))
	require.NoError(t, err)
	crash := errors.New("crash")
	e.c.auditSealHook = sealCrashAt(step, crash)
	_, err = e.c.AcceptAuditLoss(ctx, first)
	require.ErrorIs(t, err, crash)
	return e.restart()
}

// sealAppendRow appends one chained audit row through the ordinary write path.
func sealAppendRow(t *testing.T, c *KeyorixCore) {
	t.Helper()
	require.True(t, c.writeAuditEventFull(context.Background(), "test.appended_after_seal", nil, nil, nil, "", "appended after the seal record"),
		"precondition: the row is appended")
}

// TestAuditSeal_AcceptLossResume_AppendedAfterPlan_Refused: a row appended
// between the resume plan and its apply (the head the plan walked is still
// there, so the head pin alone passes) refuses the apply with the chain-moved
// wording, and the trail never reads sealed. The unchanged chain resumes and
// seals. Rows appended after the seal record but BEFORE the resume plan (a
// server ran, or a key change, before the re-run) are walked by the plan and
// still resume: that is the existing contract (#3814, the legacy half-state).
func TestAuditSeal_AcceptLossResume_AppendedAfterPlan_Refused(t *testing.T) {
	for _, step := range []string{"record", "event", "high-water"} {
		t.Run("appended/"+step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				c := sealUnfinishedAt(t, e, step)
				plan, err := sealResumePlan(t, c, sealReq())
				require.NoError(t, err)
				require.True(t, plan.Resume, "precondition: the acceptance resumes")
				sealAppendRow(t, c)

				_, err = c.AcceptAuditLoss(context.Background(), plan)
				require.Error(t, err, "a resumed acceptance over a row appended after its plan must fail")
				assert.Contains(t, err.Error(), "accept-loss: the audit chain changed since the plan was made")
				assert.Contains(t, err.Error(), "was appended after")

				r := sealSettle(t, e, e.restart())
				assert.NotEqual(t, AuditVerifyStatusSealed, r.Status, "%s %s", r.Reason, r.NotProvenReason)
				assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
			})
		})
		t.Run("unchanged/"+step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				c := sealUnfinishedAt(t, e, step)
				plan, err := sealResumePlan(t, c, sealReq())
				require.NoError(t, err)
				require.True(t, plan.Resume, "precondition: the acceptance resumes")
				_, err = c.AcceptAuditLoss(context.Background(), plan)
				require.NoError(t, err, "a resume over the chain its plan walked completes")
				assertSealed(t, e, e.restart(), 1)
			})
		})
		t.Run("appended-before-plan/"+step, func(t *testing.T) {
			t.Parallel()
			fcRun(t, func(t *testing.T, e *fcEnv) {
				c := sealUnfinishedAt(t, e, step)
				sealAppendRow(t, c)
				plan, err := sealResumePlan(t, c, sealReq())
				require.NoError(t, err, "a row the resume plan walked does not refuse it")
				require.True(t, plan.Resume, "precondition: the acceptance resumes")
				_, err = c.AcceptAuditLoss(context.Background(), plan)
				require.NoError(t, err)
				assertSealed(t, e, e.restart(), 1)
			})
		})
	}
}
