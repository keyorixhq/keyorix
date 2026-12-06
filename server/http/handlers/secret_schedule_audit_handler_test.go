package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestDeleteSecretSchedule_AuditOutage_503ScheduleStands (AUDIT-CONNECT-FAILCLOSED-1):
// deleting a schedule makes the secret readable at any time, so when the audit log
// refuses its secret.schedule_deleted row the handler answers like every other
// fail-closed mutation (sendAuditUnavailable: 503) and the schedule stands. Before
// the fix the handler deleted first, wrote the row afterwards and discarded the
// result, answering 200 with the schedule gone and no row.
func TestDeleteSecretSchedule_AuditOutage_503ScheduleStands(t *testing.T) {
	_, db := freshCoreSchedule(t)
	sid := mkSchedHandlerSecret(t, db, "del-audit-outage")
	require.NoError(t, db.Create(&models.SecretAccessSchedule{
		SecretNodeID: sid, AllowedDays: "1,2,3,4,5", StartHour: 9, EndHour: 17, Timezone: "UTC",
	}).Error)
	faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
		Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("injected: audit log refused the row"),
	})
	h, err := NewSecretHandler(core.NewKeyorixCore(faulty))
	require.NoError(t, err)
	req := withSchedUserCtx(withSchedChiParam(
		httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid), nil),
		"id", fmt.Sprintf("%d", sid),
	))
	w := httptest.NewRecorder()
	h.DeleteSecretSchedule(w, req)
	require.True(t, faulty.Fired(), "the delete's audit write was never reached")
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	var n int64
	require.NoError(t, db.Model(&models.SecretAccessSchedule{}).Where("secret_node_id = ?", sid).Count(&n).Error)
	assert.EqualValues(t, 1, n, "the delete whose audit row was refused must not commit")
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", core.EventSecretScheduleDeleted).Count(&n).Error)
	assert.Zero(t, n)
}

// TestSetSecretSchedule_ChangingConcurrently_409 (REVIEW-5207-DEEP-1 LOW-2): a set
// whose in-transaction re-read disagrees with its pre-read twice (a schedule
// appears, then is gone again) writes nothing and answers 409 with the retry hint,
// not a generic 500. The hook adds a schedule inside the first attempt's
// transaction, so that attempt finds one and rolls back (taking the row with it);
// the retry, run as the replacement, then finds none.
func TestSetSecretSchedule_ChangingConcurrently_409(t *testing.T) {
	cs, db := freshCoreSchedule(t)
	sid := mkSchedHandlerSecret(t, db, "set-changing")
	inTxReads := 0
	require.NoError(t, db.Callback().Query().Before("gorm:query").Register("schedule-set:flip", func(tx *gorm.DB) {
		if _, inTx := tx.Statement.ConnPool.(gorm.TxCommitter); !inTx {
			return
		}
		if _, ok := tx.Statement.Dest.(*models.SecretAccessSchedule); !ok {
			return
		}
		inTxReads++
		if inTxReads == 1 {
			require.NoError(t, tx.Session(&gorm.Session{NewDB: true}).Create(&models.SecretAccessSchedule{
				SecretNodeID: sid, AllowedDays: "1", StartHour: 9, EndHour: 10, Timezone: "UTC",
			}).Error)
		}
	}))
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)
	req := withSchedUserCtx(withSchedChiParam(
		httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid),
			strings.NewReader(`{"allowed_days":"*","start_hour":0,"end_hour":24,"timezone":"UTC"}`)),
		"id", fmt.Sprintf("%d", sid),
	))
	w := httptest.NewRecorder()
	h.SetSecretSchedule(w, req)
	require.Equal(t, 2, inTxReads, "both attempts must have re-read the schedule in their transaction")
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "retry")
	var n int64
	require.NoError(t, db.Model(&models.SecretAccessSchedule{}).Where("secret_node_id = ?", sid).Count(&n).Error)
	assert.Zero(t, n, "nothing may be set when the direction changed twice")
}
