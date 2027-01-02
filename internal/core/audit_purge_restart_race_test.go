// audit_purge_restart_race_test.go — a segment restart accepted between a
// retention purge's seal load and its transaction (audit_retention_break.go,
// purgeWalkSealsMoved; INV-CORE-purge-never-erases-chain-break). The restart
// writes the seal row, so the purge's transaction sees it moved and starts
// over with the restart record in the list. Real restart, real purge, both
// verifiers, on SQLite and PostgreSQL (KEYORIX_TEST_PG_DSN).
package core

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The restart completes inside the window: the purge starts over, removes
// closed segment 1 whole (#1..#9) and signs no break; the chain reads
// RESTARTED in both verifiers. A walk with the list read before the restart
// would read the changed row 5 and the genesis row as breaks and sign a
// purged break: BROKEN until the next restart.
func TestPurgeAuditLogs_RestartAcceptedBeforeTransaction_StaysRestarted(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f, _, genesis, line, _ := restartPrepared(t, b, 9, purgeRestartNow, false)
			calls := 0
			f.c.auditPurgeHook = func(step string) {
				if step != "seals-loaded" {
					return
				}
				calls++
				if calls == 1 {
					res, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
					require.NoError(t, err)
					require.Equal(t, genesis, res.GenesisID)
				}
			}
			res := f.purge(30)
			assert.Equal(t, 2, calls, "the purge must start over once after the restart moved the seal list")
			assert.Equal(t, int64(9), res.DeletedCount, "closed segment 1 is purged whole")
			assert.Equal(t, genesis, f.lowestID())
			assert.NotContains(t, f.lastPurgeDescription(), "broken")
			a, err := f.c.loadAuditRetentionAnchor(f.ctx)
			require.NoError(t, err)
			require.NotNil(t, a)
			assert.Nil(t, a.PurgedBreak, "the purge signed a break for a restart accepted before its transaction")
			f.agree(auditverify.VerdictRestarted)
		})
	}
}

// The restart writes its record and genesis row inside the window but does
// not complete (it stops after the record): the purge starts over, finds the
// restart unfinished and refuses without deleting anything (fail closed).
func TestPurgeAuditLogs_UnfinishedRestartBeforeTransaction_DeletesNothing(t *testing.T) {
	stop := errors.New("injected stop after the restart record")
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f, _, _, line, _ := restartPrepared(t, b, 9, purgeRestartNow, false)
			calls := 0
			f.c.auditPurgeHook = func(step string) {
				if step != "seals-loaded" {
					return
				}
				calls++
				if calls == 1 {
					f.c.auditSealHook = func(s string) error {
						if s == "record" {
							return stop
						}
						return nil
					}
					_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
					f.c.auditSealHook = nil
					var inc *AuditSegmentRestartIncomplete
					require.ErrorAs(t, err, &inc)
				}
			}
			var before int64
			require.NoError(t, f.db.Model(&models.AuditEvent{}).Count(&before).Error)
			_, err := f.c.PurgeAuditLogs(f.ctx, AuditLogRetentionConfig{RetentionDays: 30})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "audit log purge")
			assert.Equal(t, 1, calls, "the retry must stop at the unfinished-restart refusal, before loading seals again")
			var after int64
			require.NoError(t, f.db.Model(&models.AuditEvent{}).Count(&after).Error)
			assert.Equal(t, before+1, after, "only the restart's genesis row was added; the purge deleted nothing")
			_, found, err := f.c.storage.GetSystemMetadata(f.ctx, auditRetentionAnchorKey)
			require.NoError(t, err)
			assert.False(t, found, "a refused purge wrote a retention anchor")
		})
	}
}
