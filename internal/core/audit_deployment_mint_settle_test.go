package core

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestBindAuditDeployment_PurgeStartsBetweenCommitAndSettle (L2): a purge in
// the minting process starts after the mint's commit and before the process
// takes the id. Its seal load reads the committed id row and adopts it once
// the mint lets go of auditSealMu, so the anchor is signed bound. The hook is
// the mint's "committed" step; a GORM after-query callback on the process's
// own connection marks the purge's read of the id row (inside loadAuditSeals,
// with no production seam).
func TestBindAuditDeployment_PurgeStartsBetweenCommitAndSettle(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		db := w.open()
		mint := casReplica(t, db)
		var watching atomic.Bool
		readRow := make(chan struct{})
		var once atomic.Bool
		cbName := "test:purge-reads-deployment-row"
		require.NoError(t, db.Callback().Query().After("gorm:query").Register(cbName, func(tx *gorm.DB) {
			if watching.Load() && tx.Statement.Table == "system_metadata" &&
				strings.Contains(fmt.Sprint(tx.Statement.Vars...), auditDeploymentIDKey) && once.CompareAndSwap(false, true) {
				close(readRow)
			}
		}))
		t.Cleanup(func() { _ = db.Callback().Query().Remove(cbName) })
		done := make(chan struct{})
		var started bool
		var purged *PurgeAuditLogsResult
		var purgeErr error
		mint.auditDeploymentMintHook = func(s string) error {
			if s != "committed" || started {
				return nil
			}
			started = true
			watching.Store(true)
			go func() {
				defer close(done)
				pctx, cancel := context.WithTimeout(ctx, time.Minute)
				defer cancel()
				purged, purgeErr = mint.PurgeAuditLogs(pctx, AuditLogRetentionConfig{RetentionDays: 30})
			}()
			select {
			case <-readRow:
			case <-done:
				require.FailNow(t, "the purge ended before reading the deployment id row", "err %v", purgeErr)
			case <-time.After(30 * time.Second):
				require.FailNow(t, "the purge never read the deployment id row")
			}
			// The row read is the committed id; the process has not taken it
			// yet, so the purge must wait for settle rather than sign.
			select {
			case <-done:
				require.FailNow(t, "the purge must wait for the mint to take the id", "it ended first: %v", purgeErr)
			case <-time.After(500 * time.Millisecond):
			}
			return nil
		}
		b, err := mint.BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.True(t, started)
		<-done
		require.NoError(t, purgeErr)
		require.Equal(t, int64(3), purged.DeletedCount)
		require.True(t, b.Minted)
		requireBoundAnchor(t, w, b.Fingerprint)
		w.verify(true, true)
	})
}
