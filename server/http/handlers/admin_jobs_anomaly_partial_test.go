package handlers

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// adminJobsWithAnomalies is an AdminJobsHandler over fault storage with n unalerted
// anomalies, oldest first.
func adminJobsWithAnomalies(t *testing.T, n int) (*AdminJobsHandler, *faultstorage.FaultyStorage, *gorm.DB) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(
		&models.User{}, &models.Role{}, &models.UserRole{}, &models.Project{}, &models.Environment{},
		&models.SecretNode{}, &models.Notification{}, &models.AnomalyAlert{}, &models.AuditEvent{},
	))
	base := time.Now().Add(-time.Hour)
	for i := range n {
		require.NoError(t, db.Create(&models.AnomalyAlert{AlertType: "new_ip", Severity: "high",
			Description: "seed", AccessedBy: "someone", IPAddress: "198.51.100.7",
			DetectedAt: base.Add(time.Duration(i) * time.Second)}).Error)
	}
	fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), nil)
	return NewAdminJobsHandler(core.NewKeyorixCore(fs)), fs, db
}

func alertedCount(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.AnomalyAlert{}).Where("alerted = ?", true).Count(&n).Error)
	return n
}

// TestRunAnomalyAlerts_PartialSuccessIsReported_5069: the audit log refuses the
// second anomaly's row after the first was announced and committed. The answer must
// say what was committed (200, alerted 1, failed 1), not 503 "nothing was changed".
func TestRunAnomalyAlerts_PartialSuccessIsReported_5069(t *testing.T) {
	h, fs, db := adminJobsWithAnomalies(t, 2)
	fs.Arm(&faultstorage.FaultSpec{Method: "LogAuditEvent", NthCall: 2, Kind: faultstorage.KindError, Err: errors.New("fault-injected audit outage")})

	w := postJob(h.RunAnomalyAlerts, "/api/v1/admin/jobs/anomaly-alerts", true)
	require.True(t, fs.Fired(), "the fault never fired: the test did not reach the second anomaly")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	d := decodeData(t, w)
	assert.EqualValues(t, 1, d["alerted"])
	assert.EqualValues(t, 1, d["failed"])
	assert.EqualValues(t, 1, alertedCount(t, db), "the answer matches what is stored")
	assert.NotContains(t, w.Body.String(), "nothing was changed")
}

// TestRunAnomalyAlerts_NothingCommittedStays503_5069: when no anomaly could be
// announced the answer stays 503 (retry), as before.
func TestRunAnomalyAlerts_NothingCommittedStays503_5069(t *testing.T) {
	h, fs, db := adminJobsWithAnomalies(t, 1)
	fs.Arm(&faultstorage.FaultSpec{Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("fault-injected audit outage")})

	w := postJob(h.RunAnomalyAlerts, "/api/v1/admin/jobs/anomaly-alerts", true)
	require.True(t, fs.Fired())
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Zero(t, alertedCount(t, db))
}
