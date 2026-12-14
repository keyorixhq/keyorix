package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// KEY-RESTORE-TAILS-3 item 4 (REVIEW-5558-DEEP-1 LOW-1): before
// AUDIT-ACCEPT-ATOMIC-1 the accept-loss re-seal committed its checkpoint row
// and wrote the high-water mark in a later statement, so a database written by
// an older binary can hold a re-seal checkpoint signed under the new seal list
// above the mark from before the acceptance. The one-transaction re-seal no
// longer produces that state, so TestAcceptLoss_ResealRowAndHighWaterCommitTogether
// cannot reach it: this builds it by hand and checks that it reads broken and
// that the operator's re-run completes the acceptance.
//
// The state is built from an acceptance stopped right after the re-seal
// committed (the "high-water" step), with the stored mark put back to its
// value from before the acceptance: the legacy crash left the row and not the
// mark, and nothing after the mark ran. The one difference is the anchor
// submission, which ran here and is best-effort and outside the database.
func TestAcceptLoss_LegacyResealRowWithoutMarkResumes(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		require.Empty(t, e.c.auditHighWaterWitnessPath, "premise: no witness file, which the legacy crash would not have written")
		resume := sealDeleteRow(t, e, e.c, 3)
		plan, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(resume))
		require.NoError(t, err)
		beforeRows := untrustedCheckpoints(t, e.db)
		beforeMark := untrustedMeta(t, e.db, auditHighWaterKey)

		crash := errors.New("crash")
		e.c.auditSealHook = func(s string) error {
			if s == "high-water" {
				return crash
			}
			return nil
		}
		_, err = e.c.AcceptAuditLoss(ctx, plan)
		require.ErrorIs(t, err, crash)
		require.Equal(t, beforeRows+1, untrustedCheckpoints(t, e.db), "premise: the re-seal checkpoint row committed")
		require.NoError(t, e.db.Model(&models.SystemMetadata{}).Where(&models.SystemMetadata{Key: auditHighWaterKey}).
			Update("value", beforeMark).Error)
		var newest models.AuditCheckpoint
		require.NoError(t, e.db.Order("id DESC").First(&newest).Error)
		_, _, sig, ok := parseAuditHighWaterSealed(beforeMark)
		require.True(t, ok)
		require.NotEqual(t, newest.Signature, sig, "premise: the legacy half-state, a re-seal row above a mark that does not name it")

		c := e.restart()
		assert.NotEqual(t, AuditVerifyStatusSealed, incrVerify(t, c).Status, "a re-seal row above a stale mark must not read sealed")
		fcTick(t, e, c) // a server ran before the operator re-ran the command
		assert.NotEqual(t, AuditVerifyStatusSealed, incrVerify(t, c).Status)

		c2 := e.restart()
		again, err := sealResumePlan(t, c2, sealReq())
		require.NoError(t, err, "a re-run resumes the legacy half-state")
		require.True(t, again.Resume, "the re-run resumes the recorded seal")
		_, err = c2.AcceptAuditLoss(ctx, again)
		require.NoError(t, err)
		requireMarkNamesNewestRow(t, e, "after the re-run")
		assertSealed(t, e, e.restart(), 1)
	})
}
