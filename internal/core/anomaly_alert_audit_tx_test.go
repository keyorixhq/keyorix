package core

// anomaly_alert_audit_tx_test.go — AUDIT-FAILCLOSED-TAILS-1 item 5:
// AlertNewAnomalies marks an anomaly alerted in the same transaction as its
// security.anomaly_detected row. Red on main: the row was written best-effort
// and the alert marked alerted anyway, so a row the audit log refused meant the
// anomaly was never announced to the SOC (the next pass skipped it). SQLite
// always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAlertNewAnomalies_RefusedRowLeavesTheAlertUnalerted(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { anomalyAlertRefusedRow(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { anomalyAlertRefusedRow(t, newGovWorld(t, newCTAReview(t))) })
}

func anomalyAlertRefusedRow(t *testing.T, w *govWorld) {
	s := w.f.secret("anomaly-tx-secret", w.f.adminID)
	a := &models.AnomalyAlert{SecretNodeID: s.ID, SecretName: s.Name, AlertType: "new_ip", Severity: "high",
		Description: "anomaly-tx", AccessedBy: "someone", IPAddress: "198.51.100.7", DetectedAt: time.Now()}
	require.NoError(t, w.f.setupDB.Create(a).Error)
	alerted := func() bool {
		var cur models.AnomalyAlert
		require.NoError(t, w.f.setupDB.First(&cur, a.ID).Error)
		return cur.Alerted
	}
	before := w.rows(EventAnomalyDetected)

	w.outage.arm(EventAnomalyDetected)
	n, err := w.c.AlertNewAnomalies(w.ctx)
	fired := w.outage.fired()
	w.outage.arm("")
	require.Positive(t, fired, "the security.anomaly_detected row was never attempted")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a run that could not announce an anomaly must say so")
	require.Zero(t, n)
	require.Equal(t, before, w.rows(EventAnomalyDetected), "the refused row must not exist")
	require.False(t, alerted(), "an anomaly whose row was refused must stay unalerted, or it is never announced")

	n, err = w.c.AlertNewAnomalies(w.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the next pass announces the anomaly the refused row missed")
	require.EqualValues(t, 1, w.rows(EventAnomalyDetected)-before)
	require.True(t, alerted())

	v, err := w.c.Storage().VerifyAuditChain(w.ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, v.Reason)
}
