// audit_restart_review_race_test.go — AUDIT-RESTART-REVIEW-1: the process's
// deployment id (auditDeploymentID, "Guarded by auditSealMu") read by the
// restarted-chain walk, the purge plan and the restart's own binding while
// another goroutine of the same process writes it the way loadAuditSeals'
// adoption does (adoptAuditDeploymentID: a locked write, the last thing it
// does). Run under -race (the merge-queue test-suite does): an access that
// skips the lock is reported against that write.
package core

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// whileAdopting runs ops on their own goroutines while another goroutine
// keeps writing c's deployment id under auditSealMu, as the adoption does.
// The writer does nothing else: no database call after it orders its write
// before the readers' next access.
func whileAdopting(c *KeyorixCore, dep string, ops ...func()) {
	stop := make(chan struct{})
	adopted := make(chan struct{})
	go func() {
		defer close(adopted)
		for {
			select {
			case <-stop:
				return
			default:
				setAuditDeployment(c, dep)
			}
		}
	}()
	var wg sync.WaitGroup
	for _, op := range ops {
		wg.Go(op)
	}
	wg.Wait()
	close(stop)
	<-adopted
}

// TestRestartReview_DeploymentIDReadsHoldTheLock: a verification and a
// retention purge of a restarted chain (walkRestartedChain, planAuditPurge).
func TestRestartReview_DeploymentIDReadsHoldTheLock(t *testing.T) {
	f := brokenAtFive(t)
	line, _ := f.signedRestart(5)
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.NoError(t, err)
	f.agree(auditverify.VerdictRestarted)

	c := NewKeyorixCore(store.NewLocalStorage(f.db))
	c.SetAuditCheckpointKey(restartDiffKey, "v1")
	setAuditDeployment(c, restartDiffDep)
	const rounds = 20
	whileAdopting(c, restartDiffDep, func() {
		for range rounds {
			_, _ = c.VerifyAuditChain(f.ctx)
		}
	}, func() {
		for range rounds {
			_, _ = c.PurgeAuditLogs(f.ctx, AuditLogRetentionConfig{RetentionDays: 3650})
		}
	})

	f.freshCore(nil)
	f.agree(auditverify.VerdictRestarted)
}

// TestRestartReview_RestartBindHoldsTheLock: the restart binds the process
// to its record's deployment (bindAuditRestartDeployment).
func TestRestartReview_RestartBindHoldsTheLock(t *testing.T) {
	f := brokenAtFive(t)
	line, _ := f.signedRestart(5)
	var err error
	whileAdopting(f.c, restartDiffDep, func() {
		_, err = f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	})
	require.NoError(t, err)
	f.agree(auditverify.VerdictRestarted)
}
