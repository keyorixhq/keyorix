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

// identityOf falls back to a row's fields when its primary key is unset. No store in
// this tree needs that today: LocalStorage is the only ListSecretAccessLogs implementer
// outside test doubles, and every row it returns carries its ID, so the existing
// LiveWindowCountedOnce tests never reach the fallback. These tests drive it with a
// store that returns rows without IDs, so the fallback is covered by behaviour, not
// only by TestIdentityOf_RowsWithoutID on the helper. Why keep it rather than key on
// ID alone: rows without an ID would then all share one identity, and an earlier read
// would hide every live read of the same pass (the second test).

// storeWithoutRowIDs is a real LocalStorage whose ListSecretAccessLogs returns rows with
// ID 0. omitLiveWindow also drops the live hour from the 30-day baseline query, the
// shape of a store whose baseline excludes the detection window.
func storeWithoutRowIDs(db *gorm.DB, omitLiveWindow bool) StorageInterface {
	return hooked(store.NewLocalStorage(db), &storeHooks{
		ListSecretAccessLogs: func(next storage.Storage, ctx context.Context, secretID uint, since time.Time) ([]models.SecretAccessLog, error) {
			logs, err := next.ListSecretAccessLogs(ctx, secretID, since)
			if err != nil {
				return nil, err
			}
			if omitLiveWindow && time.Since(since) >= 2*time.Hour { // the baseline query
				logs = logsBefore(logs, time.Now().UTC().Add(-time.Hour))
			}
			out := make([]models.SecretAccessLog, len(logs))
			for i, lg := range logs {
				lg.ID = 0
				out[i] = lg
			}
			return out, nil
		},
	})
}

// Both queries return the live window with no IDs: each read still counts once (11
// reads stay under the 20-read cumulative_rate threshold, 21 cross it).
func TestCumulativeRate_LiveWindowCountedOnce_StoreWithoutRowIDs(t *testing.T) {
	assertLiveWindowVolumeRules(t, func(t *testing.T) (*gorm.DB, StorageInterface) {
		db := newAnomalyTestDB(t)
		return db, storeWithoutRowIDs(db, false)
	})
}

// The baseline query leaves out the live hour and returns older reads with no IDs. The
// live reads are different rows from those older ones, so all of them count: 5 earlier
// reads + 17 live = 22 reads in 24h raises cumulative_rate.
func TestCumulativeRate_StoreWithoutRowIDs_EarlierReadsDoNotHideLiveOnes(t *testing.T) {
	db := newAnomalyTestDB(t)
	now := time.Now().UTC()
	secret := models.SecretNode{ID: 1, ProjectID: 1, Name: "fresh", Status: "active", IsSecret: true}
	require.NoError(t, db.Create(&secret).Error)
	var logs []models.SecretAccessLog
	for i := range 5 { // 5h..9h ago: inside 24h, before the live hour
		logs = append(logs, accessLog(1, "alice", "10.0.0.1", now.Add(-time.Duration(5+i)*time.Hour)))
	}
	for i := range 17 { // the live hour
		logs = append(logs, accessLog(1, "alice", "10.0.0.1", now.Add(-time.Duration(2+i)*time.Minute)))
	}
	require.NoError(t, db.CreateInBatches(&logs, 500).Error)

	d := newScenarioDetector(t, storeWithoutRowIDs(db, true), now)
	require.NoError(t, d.RunDetection(context.Background(), []models.SecretNode{secret}))

	var alerts []models.AnomalyAlert
	require.NoError(t, db.Where("alert_type = ?", "cumulative_rate").Find(&alerts).Error)
	require.Len(t, alerts, 1, "22 reads in 24h must raise cumulative_rate")
	require.Contains(t, alerts[0].Description, "22 reads in the last 24h")
}
