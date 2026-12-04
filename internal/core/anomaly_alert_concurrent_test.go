package core

// anomaly_alert_concurrent_test.go — #5039: the scheduler pass and the admin trigger
// could both list the same unalerted anomaly and both announce it (two
// security.anomaly_detected rows, two sets of admin notifications). The mark is a
// compare-and-set now, so two concurrent runs announce each anomaly once between
// them. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// seedAnomalyAlerts creates n unalerted anomalies, oldest first (the order
// ListUnalertedAnomalyAlerts returns them in), and returns their ids.
func seedAnomalyAlerts(t *testing.T, w *govWorld, n int) []uint {
	t.Helper()
	s := w.f.secret(fmt.Sprintf("anomaly-seed-%d", time.Now().UnixNano()), w.f.adminID)
	base := time.Now().Add(-time.Hour)
	ids := make([]uint, 0, n)
	for i := range n {
		a := &models.AnomalyAlert{SecretNodeID: s.ID, SecretName: s.Name, AlertType: "new_ip", Severity: "high",
			Description: fmt.Sprintf("seed-%d", i), AccessedBy: "someone", IPAddress: "198.51.100.7",
			DetectedAt: base.Add(time.Duration(i) * time.Second)}
		require.NoError(t, w.f.setupDB.Create(a).Error)
		ids = append(ids, a.ID)
	}
	return ids
}

func alertedFlag(t *testing.T, w *govWorld, id uint) bool {
	t.Helper()
	var cur models.AnomalyAlert
	require.NoError(t, w.f.setupDB.First(&cur, id).Error)
	return cur.Alerted
}

func TestAlertNewAnomalies_ConcurrentRunsAnnounceEachAnomalyOnce(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { anomalyConcurrentRuns(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { anomalyConcurrentRuns(t, newGovWorld(t, newCTAReview(t))) })
}

func anomalyConcurrentRuns(t *testing.T, w *govWorld) {
	const alerts = 30
	ids := seedAnomalyAlerts(t, w, alerts)
	before := w.rows(EventAnomalyDetected)
	jobRanBefore := w.rows("admin_job.anomaly_alerts_run")

	// Two cores over the same database, like the scheduler and the admin trigger.
	runs := []*KeyorixCore{w.c, NewKeyorixCore(localstore.NewLocalStorage(w.f.dbA))}
	counts := make([]int, len(runs))
	errs := make([]error, len(runs))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, c := range runs {
		wg.Go(func() {
			<-start
			counts[i], errs[i] = c.AlertNewAnomalies(w.ctx)
		})
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		require.NoError(t, err, "run %d", i)
	}
	require.Equal(t, alerts, counts[0]+counts[1], "each anomaly is announced by exactly one of the runs (counts %v)", counts)
	require.EqualValues(t, alerts, w.rows(EventAnomalyDetected)-before, "one security.anomaly_detected row per anomaly, not one per run")
	for _, id := range ids {
		require.True(t, alertedFlag(t, w, id))
	}
	// A run that lost every anomaly to the other still records that it ran (F4).
	idle := int64(0)
	for _, n := range counts {
		if n == 0 {
			idle++
		}
	}
	require.Equal(t, idle, w.rows("admin_job.anomaly_alerts_run")-jobRanBefore, "one job-ran row per run that announced nothing (counts %v)", counts)
}
