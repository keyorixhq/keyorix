package core

// anomaly_alert_partial_test.go — #5069 and #5039.
//
// #5069: a run that announced some anomalies and then met an audit-log fault used to
// answer as if nothing had changed. AlertNewAnomalies now returns the count it
// committed beside a *AnomalyAlertRunError, so the transport can report the partial
// success. Fault storage is injected after the first alert's row.
//
// #5039: the scheduler pass and the admin trigger could both list the same unalerted
// anomaly and both announce it (two security.anomaly_detected rows, two sets of admin
// notifications). The mark is a compare-and-set now, so two concurrent runs announce
// each anomaly once between them. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestAlertNewAnomalies_FaultAfterFirstAlertReportsWhatWasCommitted(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { anomalyPartialRun(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { anomalyPartialRun(t, newGovWorld(t, newCTAReview(t))) })
}

func anomalyPartialRun(t *testing.T, w *govWorld) {
	ids := seedAnomalyAlerts(t, w, 3)

	// The audit log accepts the first security.anomaly_detected row and refuses every
	// later one, inside the transaction as well (WrapTx).
	var seen atomic.Int32
	c := NewKeyorixCore(hooked(localstore.NewLocalStorage(w.f.dbA), &storeHooks{
		WrapTx: true,
		LogAuditEvent: func(next storage.Storage, ctx context.Context, e *models.AuditEvent) error {
			if e.EventType == EventAnomalyDetected && seen.Add(1) > 1 {
				return errors.New("fault-injected: audit write failed after the first alert")
			}
			return next.LogAuditEvent(ctx, e)
		},
	}))
	before := w.rows(EventAnomalyDetected)

	n, err := c.AlertNewAnomalies(w.ctx)
	require.Equal(t, 1, n, "the first anomaly was announced and committed; the run must say so")
	require.Error(t, err)
	var runErr *AnomalyAlertRunError
	require.ErrorAs(t, err, &runErr, "a partial run must carry its own error type, not a bare 'nothing was changed' failure")
	require.Equal(t, 2, runErr.Failed)
	require.Equal(t, 3, runErr.Total)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable)

	require.True(t, alertedFlag(t, w, ids[0]), "the committed anomaly is alerted")
	require.False(t, alertedFlag(t, w, ids[1]))
	require.False(t, alertedFlag(t, w, ids[2]))
	require.EqualValues(t, 1, w.rows(EventAnomalyDetected)-before, "one row for the one committed announcement")

	// Nothing committed at all: no count, same typed error (the transport answers 503).
	seen.Store(1)
	n, err = c.AlertNewAnomalies(w.ctx)
	require.Zero(t, n)
	require.ErrorAs(t, err, &runErr)
	require.Equal(t, 2, runErr.Failed)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable)
}
