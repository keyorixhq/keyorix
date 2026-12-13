package core

// legal_hold_place_owed_test.go — AUDIT-OUTAGE-LEGALHOLD-1 (ask
// audit-outage-policy-1-legal-hold-place (a)).
//
// Placing a legal hold is never blocked by the audit log: the hold commits with a
// pending record of its data.legal_hold_placed row, and the audit-log retention
// purge (the one purge that commits when its own row is refused) is stopped by it.
// Lifting a hold stays fail closed. Red before the change: the placement answered
// ErrMutationAuditUnavailable and left no hold, so the purge went on deleting.
//
// The two concurrency cases pin the ordering between a placement and the purge on
// two replicas: each takes legalHoldLockKey first in its transaction. On PostgreSQL
// that lock is the only thing ordering them (red without it: the purge's hold check
// ran between the placement's insert and its commit, or the placement committed
// while a purge that had found no hold was still deleting). On SQLite every write
// transaction is BEGIN IMMEDIATE, so the cases hold with or without the lock.
// SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func legalHoldBackends(t *testing.T, run func(t *testing.T, f *ctaReview)) {
	t.Run("sqlite", func(t *testing.T) { run(t, newCTAReviewSQLite(t)) })
	t.Run("postgres", func(t *testing.T) { run(t, newCTAReview(t)) })
}

// legalHoldPurger is a core over db whose clock is 60 days ahead, so a 7-day
// retention purge reaches every audit row the fixture wrote.
func legalHoldPurger(db *gorm.DB) *KeyorixCore {
	c := NewKeyorixCore(localstore.NewLocalStorage(db))
	c.now = func() time.Time { return time.Now().AddDate(0, 0, 60) }
	return c
}

var legalHoldPurgeCfg = AuditLogRetentionConfig{RetentionDays: 7}

func countRows(t *testing.T, db *gorm.DB, model any, where string, args ...any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(model).Where(where, args...).Count(&n).Error)
	return n
}

func TestPlaceLegalHold_AuditOutage_HoldCommitsRowOwedAndPurgeStopped(t *testing.T) {
	legalHoldBackends(t, func(t *testing.T, f *ctaReview) {
		w := newGovWorld(t, f)
		purger := legalHoldPurger(f.dbB)
		db := f.setupDB
		auditRows := func() int64 { return countRows(t, db, &models.AuditEvent{}, "1 = 1") }
		placedRows := func() int64 { return countRows(t, db, &models.AuditEvent{}, "event_type = ?", EventLegalHoldPlaced) }
		placedPending := func() int64 {
			return countRows(t, db, &models.PendingAuditEvent{}, "event_type = ?", EventLegalHoldPlaced)
		}

		// Placement during an outage of its own row: the hold commits, its row is owed.
		w.outage.arm(EventLegalHoldPlaced)
		hold, err := w.c.PlaceLegalHold(w.ctx, f.adminID, "litigation INC-77")
		require.Positive(t, w.outage.fired(), "the outage never refused the placement's row: the case is vacuous")
		require.NoError(t, err, "placing a legal hold must not be blocked by the audit log")
		require.NotNil(t, hold)
		require.EqualValues(t, 1, countRows(t, db, &models.LegalHold{}, "id = ? AND released = ?", hold.ID, false),
			"the hold must be in effect")
		require.Zero(t, placedRows(), "precondition: the placement's row was refused")
		require.EqualValues(t, 1, placedPending(), "the refused row must be owed: one pending record, committed with the hold")

		// The audit-log retention purge is stopped by the hold and deletes nothing.
		before := auditRows()
		_, err = purger.PurgeAuditLogs(w.ctx, legalHoldPurgeCfg)
		require.ErrorContains(t, err, "legal hold is active")
		require.Equal(t, before, auditRows(), "a purge under hold must delete nothing")

		// Lifting stays fail closed: refused, the hold stays, the purge stays stopped.
		w.outage.arm(EventLegalHoldLifted)
		err = w.c.LiftLegalHold(w.ctx, f.adminID, "INC-77 settled")
		require.Positive(t, w.outage.fired(), "the outage never refused the lift's row: the case is vacuous")
		require.True(t, errors.Is(err, ErrMutationAuditUnavailable), "a lift whose row is refused must fail closed, got %v", err)
		require.EqualValues(t, 1, countRows(t, db, &models.LegalHold{}, "id = ? AND released = ?", hold.ID, false),
			"a refused lift must leave the hold in place")
		require.Zero(t, countRows(t, db, &models.AuditEvent{}, "event_type = ?", EventLegalHoldLifted))
		_, err = purger.PurgeAuditLogs(w.ctx, legalHoldPurgeCfg)
		require.ErrorContains(t, err, "legal hold is active")
		require.Equal(t, before, auditRows())

		// The audit log is back: the backfill writes the owed row once, marked late.
		w.outage.arm("")
		written, err := w.c.BackfillPendingAuditEvents(w.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, written)
		require.EqualValues(t, 1, placedRows(), "the backfill must write the placement's row exactly once")
		require.Zero(t, placedPending())
		var row models.AuditEvent
		require.NoError(t, db.Where("event_type = ?", EventLegalHoldPlaced).First(&row).Error)
		require.Contains(t, row.Description, "recorded late")
		require.Contains(t, row.Description, "litigation INC-77")

		// Control: once lifted, the same purge deletes rows, so the hold is what stopped it.
		require.NoError(t, w.c.LiftLegalHold(w.ctx, f.adminID, "INC-77 settled"))
		res, err := purger.PurgeAuditLogs(w.ctx, legalHoldPurgeCfg)
		require.NoError(t, err)
		require.Positive(t, res.DeletedCount, "control: without the hold this purge removes rows")
	})
}

// blockedOrDone waits until done is closed or, on PostgreSQL, until one of the
// fixture's backends waits on a lock. It reports whether done closed first. On
// SQLite it waits at most 300ms (a blocked writer there is in busy-wait, not
// visible as a lock wait).
func blockedOrDone(t *testing.T, f *ctaReview, done <-chan struct{}) bool {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	if f.appName == "" {
		deadline = time.Now().Add(300 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return true
		default:
		}
		if f.appName != "" && f.lockWaiters() > 0 {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
		return true
	default:
	}
	if f.appName != "" {
		t.Errorf("on PostgreSQL the second operation neither finished nor waited on a lock within 10s: the case shows nothing")
	}
	return false
}

func legalHoldInTx(tx *gorm.DB) bool {
	// "No active hold" is a First that found nothing: gorm.ErrRecordNotFound.
	if tx.Error != nil && !errors.Is(tx.Error, gorm.ErrRecordNotFound) {
		return false
	}
	if _, inTx := tx.Statement.ConnPool.(gorm.TxCommitter); !inTx {
		return false
	}
	_, ok := tx.Statement.Dest.(*models.LegalHold)
	return ok
}

// TestPlaceLegalHold_ConcurrentPurgeThatCheckedFirst_CommitsBeforeTheHold: replica
// A's purge has read "no hold" inside its transaction when replica B places one.
// B must not commit until A has (else A deletes rows after the hold was placed).
func TestPlaceLegalHold_ConcurrentPurgeThatCheckedFirst_CommitsBeforeTheHold(t *testing.T) {
	legalHoldBackends(t, func(t *testing.T, f *ctaReview) {
		purger := legalHoldPurger(f.dbA)
		placeDone := make(chan struct{})
		var placeErr error
		hit, placedEarly := false, false
		require.NoError(t, f.dbA.Callback().Query().After("gorm:query").Register("legal-hold-purge:after-check", func(tx *gorm.DB) {
			if hit || !legalHoldInTx(tx) {
				return
			}
			hit = true
			go func() {
				defer close(placeDone)
				_, placeErr = f.coreB.PlaceLegalHold(f.ctx, f.adminID, "litigation INC-78")
			}()
			placedEarly = blockedOrDone(t, f, placeDone)
		}))
		res, err := purger.PurgeAuditLogs(f.ctx, legalHoldPurgeCfg)
		require.True(t, hit, "the purge never read the hold inside its transaction: the case is vacuous")
		<-placeDone
		require.NoError(t, err, "the purge checked before any hold existed")
		require.Positive(t, res.DeletedCount)
		require.False(t, placedEarly,
			"the hold committed while a purge that had found no hold was still deleting: rows were purged after the hold was placed")
		require.NoError(t, placeErr)
		hold, err := f.setup.GetActiveLegalHold(f.ctx)
		require.NoError(t, err)
		require.NotNil(t, hold, "the placement must commit once the purge has")
	})
}

// TestPlaceLegalHold_ConcurrentPurgeAfterTheInsert_SeesTheHold: replica B's
// placement has inserted its hold and not yet committed when replica A's purge
// starts. A must wait for B's commit, see the hold and delete nothing.
func TestPlaceLegalHold_ConcurrentPurgeAfterTheInsert_SeesTheHold(t *testing.T) {
	legalHoldBackends(t, func(t *testing.T, f *ctaReview) {
		purger := legalHoldPurger(f.dbA)
		auditBefore := countRows(t, f.setupDB, &models.AuditEvent{}, "1 = 1")
		purgeDone := make(chan struct{})
		var purgeErr error
		hit, purgedEarly := false, false
		require.NoError(t, f.dbB.Callback().Create().After("gorm:create").Register("legal-hold-place:after-insert", func(tx *gorm.DB) {
			if hit || !legalHoldInTx(tx) {
				return
			}
			hit = true
			go func() {
				defer close(purgeDone)
				_, purgeErr = purger.PurgeAuditLogs(f.ctx, legalHoldPurgeCfg)
			}()
			purgedEarly = blockedOrDone(t, f, purgeDone)
		}))
		hold, err := f.coreB.PlaceLegalHold(f.ctx, f.adminID, "litigation INC-79")
		require.True(t, hit, "the placement never inserted its hold inside a transaction: the case is vacuous")
		<-purgeDone
		require.NoError(t, err)
		require.NotNil(t, hold)
		require.False(t, purgedEarly, "the purge finished while the placement's hold was inserted but not committed")
		require.ErrorContains(t, purgeErr, "legal hold is active", "a purge ordered after the placement must see the hold")
		require.GreaterOrEqual(t, countRows(t, f.setupDB, &models.AuditEvent{}, "1 = 1"), auditBefore,
			"a purge under hold must delete nothing")
	})
}
