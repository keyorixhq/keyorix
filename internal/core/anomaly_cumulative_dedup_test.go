package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// #4941: cumulative_rate counts the reads of the last 24h once, whether or not the
// store's 30-day baseline query already returned the live window. On LocalStorage
// (SQLite and Postgres) it does, and the live-hour reads used to be counted twice,
// so 11 reads of a secret with no history raised cumulative_rate (22 > 20).

// liveWindowReads seeds n reads of a history-less secret inside the live hour, a
// minute apart, runs one detection pass over st and returns the alert types raised.
func liveWindowReads(t *testing.T, db *gorm.DB, st StorageInterface, n int) map[string]string {
	t.Helper()
	now := time.Now().UTC()
	secret := models.SecretNode{ID: 1, ProjectID: 1, Name: "fresh", Status: "active", IsSecret: true}
	require.NoError(t, db.Create(&secret).Error)
	logs := make([]models.SecretAccessLog, 0, n)
	for i := range n {
		logs = append(logs, accessLog(1, "alice", "10.0.0.1", now.Add(-time.Duration(2+i)*time.Minute)))
	}
	require.NoError(t, db.CreateInBatches(&logs, 500).Error)

	d := newScenarioDetector(t, st, now)
	require.NoError(t, d.RunDetection(context.Background(), []models.SecretNode{secret}))

	var alerts []models.AnomalyAlert
	require.NoError(t, db.Find(&alerts).Error)
	got := map[string]string{}
	for _, a := range alerts {
		got[a.AlertType] = a.Description
	}
	return got
}

func assertLiveWindowVolumeRules(t *testing.T, open func(t *testing.T) (*gorm.DB, StorageInterface)) {
	t.Helper()
	t.Run("11 reads: frequency_spike only", func(t *testing.T) {
		db, st := open(t)
		got := liveWindowReads(t, db, st, 11)
		require.Contains(t, got["frequency_spike"], "11 reads in the last hour")
		require.NotContains(t, got, "cumulative_rate", "11 live-hour reads counted twice: %q", got["cumulative_rate"])
	})
	t.Run("21 reads: both", func(t *testing.T) {
		db, st := open(t)
		got := liveWindowReads(t, db, st, 21)
		require.Contains(t, got["frequency_spike"], "21 reads in the last hour")
		require.Contains(t, got["cumulative_rate"], "21 reads in the last 24h")
	})
}

func TestCumulativeRate_LiveWindowCountedOnce_SQLite(t *testing.T) {
	assertLiveWindowVolumeRules(t, func(t *testing.T) (*gorm.DB, StorageInterface) {
		db := newAnomalyTestDB(t)
		return db, store.NewLocalStorage(db)
	})
}

func TestCumulativeRate_LiveWindowCountedOnce_Postgres(t *testing.T) {
	base := pgTestDSN(t)
	assertLiveWindowVolumeRules(t, func(t *testing.T) (*gorm.DB, StorageInterface) {
		db := pgOpen(t, pgIsolatedSchemaDSN(t, base))
		require.NoError(t, db.AutoMigrate(&models.SecretNode{}, &models.SecretAccessLog{},
			&models.AnomalyAlert{}, &models.AuditEvent{}, &models.SystemMetadata{}))
		return db, store.NewLocalStorage(db)
	})
}

// A store whose baseline query leaves out the live window (the case the append in
// detectOneSecretAnomalies exists for) still gets the live reads counted, once.
func TestCumulativeRate_BaselineWithoutLiveWindow(t *testing.T) {
	assertLiveWindowVolumeRules(t, func(t *testing.T) (*gorm.DB, StorageInterface) {
		db := newAnomalyTestDB(t)
		return db, hooked(store.NewLocalStorage(db), &storeHooks{
			ListSecretAccessLogs: func(next storage.Storage, ctx context.Context, secretID uint, since time.Time) ([]models.SecretAccessLog, error) {
				logs, err := next.ListSecretAccessLogs(ctx, secretID, since)
				if err != nil || time.Since(since) < 2*time.Hour {
					return logs, err // the detection-window query
				}
				liveStart := time.Now().UTC().Add(-time.Hour)
				return logsBefore(logs, liveStart), nil
			},
		})
	})
}
