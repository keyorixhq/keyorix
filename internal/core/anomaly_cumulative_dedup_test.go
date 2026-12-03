package core

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// cumulative_rate counts the secret's reads of the last 24h. Its 30-day baseline
// query can already contain the live detection window (SQLite does), so a read of
// the last hour must be counted once, not once from the baseline and once from the
// window: 11 reads must not reach the 21-read threshold (#4941).

const cumulativeDedupPGSchema = "anomaly_cumulative_dedup"

func cumulativeDedupDB(t *testing.T, dialect string) *gorm.DB {
	t.Helper()
	if dialect == "sqlite" {
		return newAnomalyTestDB(t)
	}
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set")
	}
	cfg := &gorm.Config{Logger: logger.Discard}
	admin, err := gorm.Open(postgres.Open(dsn), cfg)
	require.NoError(t, err)
	require.NoError(t, admin.Exec("DROP SCHEMA IF EXISTS "+cumulativeDedupPGSchema+" CASCADE").Error)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+cumulativeDedupPGSchema).Error)
	t.Cleanup(func() { admin.Exec("DROP SCHEMA IF EXISTS " + cumulativeDedupPGSchema + " CASCADE") })
	db, err := gorm.Open(postgres.Open(pgdsn.PGSearchPathDSN(dsn, cumulativeDedupPGSchema)), cfg)
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}, &models.SecretAccessLog{},
		&models.AnomalyAlert{}, &models.AuditEvent{}, &models.SystemMetadata{}))
	return db
}

func TestCumulativeRate_LiveHourReadsCountedOnce(t *testing.T) {
	cases := []struct {
		name  string
		reads int
		fires bool
	}{
		{"11 reads in the last hour", 11, false},
		{"20 reads in the last hour", 20, false},
		{"21 reads in the last hour", 21, true},
	}
	for _, dialect := range []string{"sqlite", "postgres"} {
		for _, tc := range cases {
			t.Run(dialect+"/"+tc.name, func(t *testing.T) {
				now := time.Now().UTC()
				db := cumulativeDedupDB(t, dialect)
				secret := models.SecretNode{ID: 1, ProjectID: 1, Name: "vol", Status: "active", IsSecret: true}
				require.NoError(t, db.Create(&secret).Error)
				var logs []models.SecretAccessLog
				for d := 3; d <= 20; d += 3 { // steady history: a trusted baseline, dailyAvg < 1
					logs = append(logs, accessLog(1, "alice", "10.0.0.1", now.Add(-time.Duration(d)*24*time.Hour)))
				}
				for i := range tc.reads { // all inside the live one-hour window
					logs = append(logs, accessLog(1, "alice", "10.0.0.1", now.Add(-2*time.Minute-time.Duration(i)*time.Second)))
				}
				require.NoError(t, db.CreateInBatches(&logs, 500).Error)

				d := newScenarioDetector(t, store.NewLocalStorage(db), now)
				require.NoError(t, d.RunDetection(context.Background(), []models.SecretNode{secret}))

				var alerts []models.AnomalyAlert
				require.NoError(t, db.Where("alert_type = ?", "cumulative_rate").Find(&alerts).Error)
				if !tc.fires {
					require.Empty(t, alerts)
					return
				}
				require.Len(t, alerts, 1)
				require.Contains(t, alerts[0].Description, fmt.Sprintf("%d reads in the last 24h", tc.reads))
			})
		}
	}
}
