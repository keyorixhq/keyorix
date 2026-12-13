package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A truncation whose lost ids stay vacant while newer rows chain onto the
// survivors (the shape a rollback restore leaves once it moves the id past
// the certified head): only the survivors below the head are compared with
// the certification, so more rows above it than were lost do not refuse it,
// and the loss is measured exactly.
func TestAuditSeal_TruncationWithRowsAboveVacantHeadAccepted(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		cp, err := e.c.storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id >= ?", cp.HeadID-1).Error)
		c := e.restart()
		logIncrEvents(t, c, e.clk, int(cp.ChainedEvents)) // more rows above the head than the certification counts
		var above int64
		require.NoError(t, e.db.Raw("SELECT COUNT(*) FROM audit_events WHERE id > ?", cp.HeadID).Scan(&above).Error)
		require.Equal(t, cp.ChainedEvents, above, "precondition: the new rows took ids past the vacant head")

		plan, err := c.PlanAuditLossAcceptance(ctx, sealReq(cp.HeadID))
		require.NoError(t, err)
		require.NotNil(t, plan.Truncation)
		assert.Equal(t, cp.HeadID, plan.Truncation.CertifiedHeadID)
		assert.Equal(t, int64(2), plan.LostEvents, "the two deleted rows, not the rows written after them")
		assert.Contains(t, strings.Join(plan.Describe(), "\n"), "accepts 2 event(s) after audit event #")
		_, err = c.AcceptAuditLoss(ctx, plan)
		require.NoError(t, err)
		assertSealed(t, e, e.restart(), 1)
	})
}

// The counter-case: the certified head alone is deleted while the rows
// written after it still chain onto it. That is a gap, not a truncation:
// naming the head is refused, and nothing is written.
func TestAuditSeal_HeadDeletedUnderLaterRowsIsNotATruncation(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		cp, err := e.c.storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		logIncrEvents(t, e.c, e.clk, 3)
		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = ?", cp.HeadID).Error)
		c := e.restart()
		before := sealWriteState(t, c)
		sealRefused(t, c, sealReq(cp.HeadID), "the walk breaks at audit event #")
		require.Equal(t, before, sealWriteState(t, c))
	})
}
