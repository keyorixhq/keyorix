package auditverify_test

// #5926 (found by ADR-134-REVISE-1 part C): a chain that reads BROKEN because
// a row was changed, deleted or rewritten must not read VALID after a normal
// time-based retention purge removes that row: not online (VerifyAuditChain),
// not offline (auditverify.Verify with the checkpoint key), not against an
// anchor published before the break. The purge still runs (retention is a
// legal duty); the break survives in the signed v4 retention anchor. Run on
// SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// purgeEnv is the part of diffFixture and pgFixture these tests use.
type purgeEnv struct {
	ctx  context.Context
	db   *gorm.DB
	core *core.KeyorixCore
	log  func(n int, age time.Duration)
	open func() *auditverify.DB
}

func onBothBackendsPurge(t *testing.T, fn func(t *testing.T, e purgeEnv)) {
	t.Run("sqlite", func(t *testing.T) {
		f := newDiffFixture(t)
		fn(t, purgeEnv{ctx: f.ctx, db: f.db, core: f.core, log: f.logEvents, open: f.openIndependent})
	})
	t.Run("postgres", func(t *testing.T) {
		f := newPGFixture(t)
		fn(t, purgeEnv{ctx: f.ctx, db: f.db, core: f.core, log: f.logEvents, open: f.openIndependent})
	})
}

// publishedAnchor is the newest checkpoint as an export-checkpoint bundle.
func (e purgeEnv) publishedAnchor(t *testing.T) *auditverify.ExternalAnchorBundle {
	t.Helper()
	cp, err := e.open().LatestCheckpoint(e.ctx)
	require.NoError(t, err)
	require.NotNil(t, cp)
	return &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash,
		KeyVersion: cp.KeyVersion, Signature: cp.Signature}
}

// verdicts returns the online verdict and the offline ones (key only, key plus
// the published anchor).
func (e purgeEnv) verdicts(t *testing.T, anchor *auditverify.ExternalAnchorBundle) (online bool, reason string, offline, withAnchor auditverify.Verdict) {
	t.Helper()
	v, err := e.core.VerifyAuditChain(e.ctx)
	require.NoError(t, err)
	got, err := auditverify.Verify(e.ctx, e.open(), auditverify.Options{CheckpointKey: fixedCheckpointKey})
	require.NoError(t, err)
	gotA, err := auditverify.Verify(e.ctx, e.open(), auditverify.Options{CheckpointKey: fixedCheckpointKey, ExternalAnchor: anchor})
	require.NoError(t, err)
	return v.Valid, v.Reason + " / offline: " + got.Reason + " / anchor: " + gotA.Reason, got.Verdict, gotA.Verdict
}

func (e purgeEnv) row(t *testing.T, id uint) *models.AuditEvent {
	t.Helper()
	var r models.AuditEvent
	require.NoError(t, e.db.First(&r, id).Error)
	return &r
}

// purgeAfterBreak builds 5 old and 5 recent events, a checkpoint over all 10
// and its published anchor, applies tamper, checks that every verifier reads
// BROKEN, runs the normal 7-day purge (removes #1-#5) and checks again.
func purgeAfterBreak(t *testing.T, tamper func(t *testing.T, e purgeEnv)) {
	onBothBackendsPurge(t, func(t *testing.T, e purgeEnv) {
		e.log(5, 40*24*time.Hour)
		e.log(5, time.Hour)
		_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, written)
		anchor := e.publishedAnchor(t)

		tamper(t, e)
		online, reason, offline, withAnchor := e.verdicts(t, anchor)
		require.False(t, online, "test bug: the tamper must break the chain before the purge")
		require.Equal(t, auditverify.VerdictBroken, offline, "test bug: %s", reason)
		require.Equal(t, auditverify.VerdictBroken, withAnchor, "test bug: %s", reason)

		res, err := e.core.PurgeAuditLogs(e.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
		require.NoError(t, err, "retention is a legal duty: the purge still runs on a broken chain")
		require.Positive(t, res.DeletedCount)

		online, reason, offline, withAnchor = e.verdicts(t, anchor)
		require.True(t, !online && offline != auditverify.VerdictValid && withAnchor != auditverify.VerdictValid,
			"a purge erased the break: online valid=%v, offline %s, offline with the published anchor %s (%s)", online, offline, withAnchor, reason)
	})
}

func TestPurgeAfterBreak_ModifiedRowInPurgedRange_NeverValid(t *testing.T) {
	purgeAfterBreak(t, func(t *testing.T, e purgeEnv) {
		require.NoError(t, e.db.Exec("UPDATE audit_events SET description = 'forged' WHERE id = 3").Error)
	})
}

func TestPurgeAfterBreak_DeletedRowInPurgedRange_NeverValid(t *testing.T) {
	purgeAfterBreak(t, func(t *testing.T, e purgeEnv) {
		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 3").Error)
	})
}

// Rows #2-#4 rewritten with recomputed hashes; #5 no longer links.
func TestPurgeAfterBreak_RewrittenRowsInPurgedRange_NeverValid(t *testing.T) {
	purgeAfterBreak(t, func(t *testing.T, e purgeEnv) {
		prev := e.row(t, 1).EntryHash
		for id := uint(2); id <= 4; id++ {
			r := e.row(t, id)
			r.Description = "rewritten"
			r.PrevHash = prev
			r.EntryHash = store.ComputeAuditEntryHash(r, prev)
			require.NoError(t, e.db.Exec("UPDATE audit_events SET description = ?, prev_hash = ?, entry_hash = ? WHERE id = ?",
				r.Description, r.PrevHash, r.EntryHash, id).Error)
			prev = r.EntryHash
		}
	})
}

// The changed row is #6, the first row the purge keeps.
func TestPurgeAfterBreak_ModifiedRowJustAfterCutoff_NeverValid(t *testing.T) {
	purgeAfterBreak(t, func(t *testing.T, e purgeEnv) {
		require.NoError(t, e.db.Exec("UPDATE audit_events SET description = 'forged' WHERE id = 6").Error)
	})
}

// Backdating: every row is recent, a database writer moves event_time of #1-#8
// back 40 days. The change breaks the chain (event_time is hashed); the next
// scheduled purge then deletes rows that were not due.
func TestPurgeAfterBreak_BackdatedRecentRows_NeverValid(t *testing.T) {
	onBothBackendsPurge(t, func(t *testing.T, e purgeEnv) {
		e.log(10, time.Hour)
		_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, written)
		anchor := e.publishedAnchor(t)
		require.NoError(t, e.db.Exec("UPDATE audit_events SET event_time = ? WHERE id <= 8", time.Now().UTC().Add(-40*24*time.Hour)).Error)
		online, reason, offline, _ := e.verdicts(t, anchor)
		require.False(t, online, "test bug: %s", reason)
		require.Equal(t, auditverify.VerdictBroken, offline, "test bug: %s", reason)

		res, err := e.core.PurgeAuditLogs(e.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
		require.NoError(t, err)
		require.Equal(t, int64(8), res.DeletedCount, "rows that were one hour old were purged")
		online, reason, offline, withAnchor := e.verdicts(t, anchor)
		require.True(t, !online && offline != auditverify.VerdictValid && withAnchor != auditverify.VerdictValid,
			"a purge of backdated rows erased the break: online valid=%v, offline %s, offline with the published anchor %s (%s)", online, offline, withAnchor, reason)
	})
}
