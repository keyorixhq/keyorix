// audit_seal_resume_head_moved_test.go — AUDIT-PWCHANGE-1 item 3: completing an
// unfinished acceptance re-signs the checkpoint and high-water mark from the
// chain as it is, so the resume plan (auditLossResumeCheck) refuses a chain that
// moved since the seal record was written: fewer survivors than it recorded, or
// its surviving head gone although the count still holds (the head deleted and a
// row appended in its place). Nothing is written either way. Both refusals had
// no test.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditSeal_ResumeRefusesChainMovedSinceTheRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		append bool // a row appended after the sealed head was deleted
		want   string
	}{
		{"survivor removed", false, "rows were removed since"},
		{"head replaced by an appended row", true, "the surviving head seal #1 recorded, is missing or rewritten"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				resume := sealDeleteRow(t, e, e.c, 3)
				sealCrashAfterRecord(t, e, sealReq(resume))

				// Calibration: untouched, the unfinished record plans as a resume.
				plan, err := e.restart().PlanAuditLossAcceptance(ctx, sealReq())
				require.NoError(t, err)
				require.True(t, plan.Resume)
				require.NotZero(t, plan.After.HeadID)

				require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = ?", plan.After.HeadID).Error)
				if tc.append {
					logIncrEvents(t, e.restart(), e.clk, 1)
					var head uint
					require.NoError(t, e.db.Raw("SELECT MAX(id) FROM audit_events").Scan(&head).Error)
					require.Greater(t, head, plan.After.HeadID, "precondition: the appended row is a new head")
				}

				c := e.restart()
				before := sealWriteState(t, c)
				_, err = c.PlanAuditLossAcceptance(ctx, sealReq())
				require.ErrorIs(t, err, ErrAuditLossRefused, "a resume over a moved chain must be refused")
				assert.Contains(t, err.Error(), tc.want)
				assert.Equal(t, before, sealWriteState(t, c), "nothing is written")
			})
		})
	}
}
