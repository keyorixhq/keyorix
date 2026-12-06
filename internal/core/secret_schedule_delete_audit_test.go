package core

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestDeleteSecretSchedule_FailsClosed (AUDIT-CONNECT-FAILCLOSED-1, review of
// #5207): a secret with no access schedule is readable at any time, so deleting
// its schedule opens the read window to every hour of every day. That widening
// must not commit without its secret.schedule_deleted row: a tagged delete
// during an audit outage is refused and the schedule stands. Red on main: the
// handler wrote the row after the commit through c.storage and discarded the
// result, so the success leg found no row from the core call and the outage leg
// found the schedule gone and the call reporting success.
func TestDeleteSecretSchedule_FailsClosed(t *testing.T) {
	runGovRowKinds(t, []govRowKind{
		{name: "schedule-delete", eventType: scheduleDeletedEvent, setup: scheduleDeleteTarget},
	})
}

// TestDeleteSecretSchedule_NoSchedule_AuditedNothingChanges: deleting a schedule
// that does not exist stays idempotent for a tagged caller: it succeeds and
// writes its secret.schedule_deleted row (the request is audited, as the
// transport did before), and during an audit outage it is refused and still
// leaves no schedule, no row and no owed row.
func TestDeleteSecretSchedule_NoSchedule_AuditedNothingChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    func(t *testing.T) *ctaReview
	}{{"sqlite", newCTAReviewSQLite}, {"postgres", newCTAReview}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newGovWorld(t, tc.f(t))
			s := w.f.secret("sched-del-none", w.f.adminID)
			ctx := WithMutationAuditActor(w.ctx, w.f.adminID)
			rows, pending := w.rows(scheduleDeletedEvent), w.pending(scheduleDeletedEvent)
			require.NoError(t, w.c.DeleteSecretSchedule(ctx, s.ID))
			require.EqualValues(t, 1, w.rows(scheduleDeletedEvent)-rows, "an idempotent delete is still audited")
			rows = w.rows(scheduleDeletedEvent)
			w.outage.arm(scheduleDeletedEvent)
			err := w.c.DeleteSecretSchedule(ctx, s.ID)
			w.outage.arm("")
			require.ErrorIs(t, err, ErrMutationAuditUnavailable)
			require.Equal(t, rows, w.rows(scheduleDeletedEvent), "the refused %s row must not exist", scheduleDeletedEvent)
			require.Equal(t, pending, w.pending(scheduleDeletedEvent), "a fail-closed delete owes no %s row", scheduleDeletedEvent)
			require.Zero(t, w.count(&models.SecretAccessSchedule{}, "secret_node_id = ?", s.ID))
		})
	}
}

// scheduleDeletedEvent is EventSecretScheduleDeleted spelled out, so this file
// also compiles against the code before the fix (red proof).
const scheduleDeletedEvent = "secret.schedule_deleted"

// scheduleDeleteTarget seeds a secret with a 09-17 weekday schedule and deletes
// that schedule as the fixture admin, through a tagged ctx.
func scheduleDeleteTarget(w *govWorld, tag string) govTarget {
	s := w.f.secret("sched-del-"+tag, w.f.adminID)
	require.NoError(w.t, w.f.dbA.Create(&models.SecretAccessSchedule{
		SecretNodeID: s.ID, AllowedDays: "1,2,3,4,5", StartHour: 9, EndHour: 17, Timezone: "UTC",
	}).Error)
	return govTarget{
		mutate: func() error {
			return w.c.DeleteSecretSchedule(WithMutationAuditActor(w.ctx, w.f.adminID), s.ID)
		},
		committed: func() bool {
			return w.count(&models.SecretAccessSchedule{}, "secret_node_id = ?", s.ID) == 0
		},
	}
}
