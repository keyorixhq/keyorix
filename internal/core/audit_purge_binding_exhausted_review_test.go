// audit_purge_binding_exhausted_review_test.go — AUDIT-RESTART-REVIEW-1: the
// other half of purgeWalkSealAttempts. TestPurgeAuditLogs_SealListKeepsMoving_DeletesNothing
// pins the bound for a seal list that keeps moving (errPurgeWalkSealsMoved);
// this pins it for a binding that never settles (errPurgeDeploymentBound).
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestRestartReview_PurgeBindingNeverSettles_DeletesNothing: every attempt's
// transaction finds the audit_deployment_id row naming another id than the
// one the purge signs under (injected: the hook drops the id the attempt
// adopted, after its seal load). After purgeWalkSealAttempts the purge gives
// up with errPurgeDeploymentBound, deletes nothing, leaves the bound anchor
// as it was, and the trail verifies bound in both verifiers.
func TestRestartReview_PurgeBindingNeverSettles_DeletesNothing(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		minted, err := casReplica(t, w.open()).BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.True(t, minted.Minted)
		w.verify(true, true)
		anchor := func() string {
			v, found, err := w.core(true).storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
			require.NoError(t, err)
			require.True(t, found)
			return v
		}
		count := func() int64 {
			var n int64
			require.NoError(t, w.open().Model(&models.AuditEvent{}).Count(&n).Error)
			return n
		}
		beforeAnchor, beforeRows := anchor(), count()

		purger := casReplica(t, w.open())
		attempts := 0
		purger.auditPurgeHook = func(step string) {
			if step == "seals-loaded" {
				attempts++
				setAuditDeployment(purger, "")
			}
		}
		_, err = purger.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.ErrorIs(t, err, errPurgeDeploymentBound)
		assert.Equal(t, purgeWalkSealAttempts, attempts, "the purge tries exactly purgeWalkSealAttempts times")
		assert.Equal(t, beforeRows, count(), "a purge that gave up deleted rows")
		assert.Equal(t, beforeAnchor, anchor(), "a purge that gave up moved the anchor")
		w.verify(true, true)
		requireBoundAnchor(t, w, minted.Fingerprint)

		// The binding settles: the next purge removes the three old rows.
		purger.auditPurgeHook = nil
		r, err := purger.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, err)
		assert.Equal(t, int64(3), r.DeletedCount)
		w.verify(true, true)
		requireBoundAnchor(t, w, minted.Fingerprint)
	})
}
