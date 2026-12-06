package core

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestSetSecretSchedule_FirstScheduleOwed_ReplacementFailsClosed
// (AUDIT-CONNECT-FAILCLOSED-1): a secret with no access schedule is readable at
// any time, so its FIRST schedule only narrows (no one gains a read): the set
// commits during an audit outage and its secret.schedule_set row is owed.
// Replacing a schedule may widen the window: during an outage it must not commit.
// Red on main: the handler wrote the row after the commit through c.storage and
// discarded the result, so the success leg found no row from the core call and
// the outage leg found the replacement standing.
func TestSetSecretSchedule_FirstScheduleOwed_ReplacementFailsClosed(t *testing.T) {
	runGovRowKinds(t, []govRowKind{
		{name: "schedule-first", eventType: scheduleSetEvent, owed: true, setup: scheduleSetTarget(false)},
		{name: "schedule-replace", eventType: scheduleSetEvent, setup: scheduleSetTarget(true)},
	})
}

// scheduleSetEvent is EventSecretScheduleSet spelled out, so this file also
// compiles against the code before the fix (red proof).
const scheduleSetEvent = "secret.schedule_set"

// scheduleSetTarget seeds a secret (with a 09-17 weekday schedule when existing)
// and sets an any-time schedule on it as the fixture admin, through a tagged ctx.
func scheduleSetTarget(existing bool) func(w *govWorld, tag string) govTarget {
	return func(w *govWorld, tag string) govTarget {
		s := w.f.secret("sched-"+tag, w.f.adminID)
		if existing {
			require.NoError(w.t, w.f.dbA.Create(&models.SecretAccessSchedule{
				SecretNodeID: s.ID, AllowedDays: "1,2,3,4,5", StartHour: 9, EndHour: 17, Timezone: "UTC",
			}).Error)
		}
		return govTarget{
			mutate: func() error {
				_, err := w.c.SetSecretSchedule(WithMutationAuditActor(w.ctx, w.f.adminID), s.ID, "*", 0, 24, "UTC")
				return err
			},
			committed: func() bool {
				return w.count(&models.SecretAccessSchedule{}, "secret_node_id = ? AND allowed_days = ? AND end_hour = ?", s.ID, "*", 24) == 1
			},
		}
	}
}

// TestSetSecretSchedule_ConcurrentFirstSet_RetriesAsReplacement: A reads "no
// schedule" outside its transaction, then B sets the secret's first schedule
// before A's transaction starts. A's write would now replace B's window, so it
// must run as the fail-closed replacement: during an audit outage it is refused
// and B's window stands. Without the in-transaction re-read A committed as the
// owed first set and widened B's 09-17 weekday window to any time.
func TestSetSecretSchedule_ConcurrentFirstSet_RetriesAsReplacement(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { concurrentFirstScheduleSet(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { concurrentFirstScheduleSet(t, newGovWorld(t, newCTAReview(t))) })
}

func concurrentFirstScheduleSet(t *testing.T, w *govWorld) {
	s := w.f.secret("sched-race", w.f.adminID)
	var errB error
	fired := false
	require.NoError(t, w.f.dbA.Callback().Query().After("gorm:query").Register("schedule-set:after-unlocked-read", func(tx *gorm.DB) {
		// No row yet, so the read ends in gorm.ErrRecordNotFound: tx.Error is not
		// a reason to skip here.
		if fired {
			return
		}
		if _, inTx := tx.Statement.ConnPool.(gorm.TxCommitter); inTx {
			return
		}
		if _, ok := tx.Statement.Dest.(*models.SecretAccessSchedule); !ok {
			return
		}
		fired = true
		_, errB = w.f.coreB.SetSecretSchedule(WithMutationAuditActor(w.ctx, w.f.adminID), s.ID, "1,2,3,4,5", 9, 17, "UTC")
	}))

	w.outage.arm(scheduleSetEvent)
	_, errA := w.c.SetSecretSchedule(WithMutationAuditActor(w.ctx, w.f.adminID), s.ID, "*", 0, 24, "UTC")
	w.outage.arm("")
	require.True(t, fired, "the hook never fired: A made no unlocked schedule read, the case is vacuous")
	require.NoError(t, errB, "B's first schedule, which ran first, must commit")
	require.ErrorIs(t, errA, ErrMutationAuditUnavailable, "A replaced B's schedule: a replacement fails closed during an audit outage")
	var got models.SecretAccessSchedule
	require.NoError(t, w.f.dbA.Where("secret_node_id = ?", s.ID).First(&got).Error)
	require.Equal(t, "1,2,3,4,5", got.AllowedDays, "B's narrow window must stand after A's refused replacement")
	require.Equal(t, 17, got.EndHour)
}
