// audit_purge_seal_race_test.go — the seal list a retention purge walks with
// is the one stored when its transaction runs (audit_retention_break.go,
// purgeWalkSealsMoved; INV-CORE-purge-never-erases-chain-break).
package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A loss accepted between the purge's seal load and its transaction: the
// purge starts over with the new list, so the accepted gap is stepped over
// and no purged break is signed. Before the fix the walk used the list read
// earlier, read the sealed gap as a break, and the signed anchor kept the
// chain BROKEN.
func TestPurgeAuditLogs_SealAcceptedBeforeTransaction_NoPurgedBreak(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		resume := sealDeleteRow(t, e, e.c, 3)
		admin := e.restart() // the offline accept-loss process
		calls := 0
		e.c.auditPurgeHook = func(step string) {
			if step != "seals-loaded" {
				return
			}
			calls++
			if calls == 1 {
				sealAccept(t, admin, sealReq(resume))
			}
		}
		prbPurgeAll(t, e, e.c)
		assert.Equal(t, 2, calls, "the purge must start over once after the seal list moved")

		a, err := e.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Nil(t, a.PurgedBreak, "the purge signed a break for a gap accepted before its transaction")
		assert.Zero(t, countEventsLike(t, e.db, "system.audit_purge", "%first broken #%"))
		v, err := e.c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		assert.True(t, v.Valid, "full walk after the purge: %s", v.Reason)
	})
}

// A seal row that keeps changing under the purge: after purgeWalkSealAttempts
// tries it gives up and deletes nothing (fail closed).
func TestPurgeAuditLogs_SealListKeepsMoving_DeletesNothing(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		calls := 0
		e.c.auditPurgeHook = func(string) {
			calls++
			require.NoError(t, e.db.Save(&models.SystemMetadata{Key: auditSealsKey, Value: fmt.Sprintf("moved-%d", calls)}).Error)
		}
		var before int64
		require.NoError(t, e.db.Model(&models.AuditEvent{}).Count(&before).Error)
		e.clk.t = maxTime(e.clk.t, time.Now().UTC()).AddDate(0, 0, 60)
		_, err := e.c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.ErrorIs(t, err, errPurgeWalkSealsMoved)
		assert.Equal(t, purgeWalkSealAttempts, calls)
		var after int64
		require.NoError(t, e.db.Model(&models.AuditEvent{}).Count(&after).Error)
		assert.Equal(t, before, after, "a purge that gave up deleted rows")
	})
}
