// audit_retention_restart_test.go — #6099: a retention purge after a segment
// restart (ADR-134 §10.1 rules 1, 2 and 7). Each case runs the real restart
// (ApplyAuditSegmentRestart), the real PurgeAuditLogs, then both verifiers,
// on SQLite and PostgreSQL (KEYORIX_TEST_PG_DSN).
package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The core clock runs 60 days ahead of the host's, so a 30-day purge removes
// the events the core stamps with the host clock (time.Now: the restart's
// completion event, the purge's own event) along with purgeRestartOld ones.
var (
	purgeRestartNow    = time.Now().UTC().Add(60 * 24 * time.Hour).Truncate(time.Second)
	purgeRestartOld    = time.Now().UTC().Add(-60 * 24 * time.Hour).Truncate(time.Second) // before the cutoff
	purgeRestartRecent = purgeRestartNow.Add(-time.Hour)                                  // after it
)

// purgeRestartCase builds the trail: ids 1..3, the marker #4 and #5..#9, the
// first oldCount of them dated purgeRestartOld and the rest
// purgeRestartRecent; a checkpoint; row 5 changed with no original; the real
// restart closing #1..#9 with genesis #10 dated genesisAt and its completion
// event #11 (host clock: old); then after, events at purgeRestartRecent. It returns with the clock at purgeRestartNow.
func purgeRestartCase(t *testing.T, b olderReplicaBackend, oldCount int, genesisAt time.Time, after func(f *restartDiff)) *restartDiff {
	f, _ := restartedOn(t, b, oldCount, genesisAt, false, after)
	return f
}

// restartedOn is purgeRestartCase; withState first runs a server tick, which
// saves the verification state (and appends its marker, so the genesis row is
// #11), and returns that state row as it stood before the restart.
func restartedOn(t *testing.T, b olderReplicaBackend, oldCount int, genesisAt time.Time, withState bool, after func(f *restartDiff)) (*restartDiff, string) {
	t.Helper()
	f, preState, genesis, line, setNow := restartPrepared(t, b, oldCount, genesisAt, withState)
	res, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.NoError(t, err)
	require.Equal(t, genesis, res.GenesisID)
	setNow(purgeRestartNow)
	f.at = purgeRestartRecent
	if after != nil {
		after(f)
	}
	return f, preState
}

// restartPrepared is restartedOn up to the restart: the trail, the
// checkpoint, the changed row 5 and the signed restart line, not yet applied.
// It also returns the genesis id the restart will write and a setter for the
// core clock (genesisAt until set).
func restartPrepared(t *testing.T, b olderReplicaBackend, oldCount int, genesisAt time.Time, withState bool) (f *restartDiff, preState string, genesis uint, line string, setNow func(time.Time)) {
	t.Helper()
	ctx := context.Background()
	path, pgDSN, open := b.setup(t)
	db := open()
	require.NoError(t, kxstorage.MigrateExisting(db))
	now := genesisAt
	c := NewKeyorixCore(store.NewLocalStorage(db))
	c.now = func() time.Time { return now }
	c.SetAuditCheckpointKey(restartDiffKey, "v1")
	setAuditDeployment(c, restartDiffDep)
	f = &restartDiff{t: t, ctx: ctx, path: path, pgDSN: pgDSN, db: db, c: c}
	at := func(id int) time.Time {
		if id <= oldCount {
			return purgeRestartOld
		}
		return purgeRestartRecent
	}
	for id := 1; id <= 9; id++ {
		f.at = at(id)
		if id == 4 {
			f.event(auditDeploymentBoundEvent, "audit trail bound to this deployment (deployment "+restartDiffDep+")")
			continue
		}
		f.events(1)
	}
	f.setMeta(auditDeploymentIDKey, restartDiffDep)
	_, _, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	genesis = uint(10)
	if withState {
		c.SetAuditIncrementalVerification(24*time.Hour, 3)
		c.auditVerifyMinWidth = 1
		_, err = c.RunAuditVerificationTick(ctx)
		require.NoError(t, err)
		preState, _, err = c.storage.GetSystemMetadata(ctx, auditVerifyStateKey)
		require.NoError(t, err)
		var n int64
		require.NoError(t, db.Model(&models.AuditEvent{}).Count(&n).Error)
		genesis = uint(n) + 1
	}
	f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
	line, _ = f.signedRestart(5)
	return f, preState, genesis, line, func(t time.Time) { now = t }
}

func (f *restartDiff) purge(days int) *PurgeAuditLogsResult {
	f.t.Helper()
	res, err := f.c.PurgeAuditLogs(f.ctx, AuditLogRetentionConfig{RetentionDays: days})
	require.NoError(f.t, err)
	return res
}

func (f *restartDiff) lowestID() uint {
	f.t.Helper()
	var r models.AuditEvent
	require.NoError(f.t, f.db.Order("id").First(&r).Error)
	return r.ID
}

func (f *restartDiff) lastPurgeDescription() string {
	f.t.Helper()
	var r models.AuditEvent
	require.NoError(f.t, f.db.Where("event_type = ?", "system.audit_purge").Order("id desc").First(&r).Error)
	return r.Description
}

// (a) The cutoff falls inside closed segment 1 (#1..#6 old, #7..#9 recent):
// the purge stops before the segment (rule 1) instead of cutting into it, and
// the chain stays RESTARTED in both verifiers.
func TestPurgeRestarted_PrefixInsideClosedSegment_Capped(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f := purgeRestartCase(t, b, 6, purgeRestartNow, func(f *restartDiff) { f.events(2) })
			f.agree(auditverify.VerdictRestarted)
			res := f.purge(30)
			assert.Zero(t, res.DeletedCount, "closed segment 1 is purged whole or not at all")
			assert.Equal(t, uint(1), f.lowestID())
			assert.Contains(t, f.lastPurgeDescription(), "closed segment 1 (#1..#9) is purged whole or not at all")
			f.agree(auditverify.VerdictRestarted)
		})
	}
}

// (b) The purge removes closed segment 1 and its genesis row (rule 2): the
// chain stays RESTARTED (§10.2 row 28). Without the anchor the same rows read
// deleted, not purged.
func TestPurgeRestarted_ClosedSegmentAndGenesisPurged_StaysRestarted(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f := purgeRestartCase(t, b, 9, purgeRestartOld.Add(time.Hour), func(f *restartDiff) { f.events(2) })
			f.agree(auditverify.VerdictRestarted)
			res := f.purge(30)
			assert.Equal(t, int64(11), res.DeletedCount, "#1..#9, the genesis #10 and the completion event #11")
			assert.Equal(t, uint(12), f.lowestID())
			f.agree(auditverify.VerdictRestarted)

			f.exec("DELETE FROM system_metadata WHERE key = ?", auditRetentionAnchorKey)
			r, err := auditverify.Verify(f.ctx, f.offlineDB(), auditverify.Options{CheckpointKey: restartDiffKey})
			require.NoError(t, err)
			assert.Equal(t, auditverify.VerdictBroken, r.Verdict, "without the anchor the rows are deleted, not purged")
		})
	}
}

// (c) The purge removes exactly closed segment 1 and keeps the genesis row
// (the completion event after it is old, the genesis row recent):
// RESTARTED offline and online (before #6099 offline read BROKEN).
func TestPurgeRestarted_ExactlyClosedSegmentPurged_StaysRestarted(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f := purgeRestartCase(t, b, 9, purgeRestartNow, func(f *restartDiff) { f.events(2) })
			res := f.purge(30)
			assert.Equal(t, int64(9), res.DeletedCount)
			assert.Equal(t, uint(10), f.lowestID())
			assert.NotContains(t, f.lastPurgeDescription(), "broken")
			f.agree(auditverify.VerdictRestarted)
		})
	}
}

// A break in the current segment that a purge removes stays in force: BROKEN
// in both verifiers, at that row (rule 7).
func TestPurgeRestarted_CurrentSegmentBreakPurged_StaysBroken(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f := purgeRestartCase(t, b, 9, purgeRestartOld.Add(time.Hour), func(f *restartDiff) {
				f.at = purgeRestartOld.Add(2 * time.Hour)
				f.events(2) // #12, #13: old
				f.at = purgeRestartRecent
				f.events(2) // #14, #15
				f.exec("UPDATE audit_events SET description = ? WHERE id = 12", "forged")
			})
			f.agree(auditverify.VerdictBroken)
			res := f.purge(30)
			assert.Equal(t, int64(13), res.DeletedCount)
			assert.Contains(t, f.lastPurgeDescription(), "first broken #12")
			r, _ := f.agree(auditverify.VerdictBroken)
			require.NotNil(t, r.FirstBrokenID)
			assert.Equal(t, uint64(12), *r.FirstBrokenID)
			v, err := f.c.VerifyAuditChain(f.ctx)
			require.NoError(t, err)
			require.NotNil(t, v.FirstBrokenID)
			assert.Equal(t, uint(12), *v.FirstBrokenID)
		})
	}
}

// A closed segment that no longer verifies (a row in it edited after the
// restart) stops the purge before it deletes anything: the purge removes
// nothing and the chain stays BROKEN in both verifiers (planAuditPurge).
func TestPurgeRestarted_TamperedClosedSegment_PurgeRemovesNothing(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			f := purgeRestartCase(t, b, 9, purgeRestartOld.Add(time.Hour), func(f *restartDiff) { f.events(2) })
			f.agree(auditverify.VerdictRestarted)
			f.exec("UPDATE audit_events SET description = ? WHERE id = 3", "tampered after restart")
			f.agree(auditverify.VerdictBroken)
			res := f.purge(30)
			assert.Zero(t, res.DeletedCount)
			assert.Equal(t, uint(1), f.lowestID())
			assert.Contains(t, f.lastPurgeDescription(), "the purge removed nothing")
			f.agree(auditverify.VerdictBroken)
		})
	}
}
