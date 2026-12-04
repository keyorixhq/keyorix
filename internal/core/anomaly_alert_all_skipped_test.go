package core

// anomaly_alert_all_skipped_test.go — REVIEW-5104-DEEP-1 L1: a run that listed
// anomalies but found every one already claimed by a concurrent run (#5039)
// announced nothing, so it must still write the admin_job.anomaly_alerts_run
// "job ran" row (F4 audit-completeness), like a run over an empty queue.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAlertNewAnomalies_EveryAlertClaimedByAConcurrentRunStillAuditsTheRun(t *testing.T) {
	const actorID = uint(4242)
	captured := captureLastAdminJobAuditEvent(t, func(store *MockStorage) {
		store.On("ListUnalertedAnomalyAlerts", mock.Anything).Return([]models.AnomalyAlert{
			{ID: 1, AlertType: "new_ip", Severity: "high"},
			{ID: 2, AlertType: "new_ip", Severity: "high"},
		}, nil)
		store.On("MarkAnomalyAlertAlerted", mock.Anything, mock.Anything).Return(storage.ErrAnomalyAlertAlreadyAlerted)
	}, func(c *KeyorixCore) {
		n, err := c.AlertNewAnomalies(WithAuditActor(context.Background(), actorID))
		require.NoError(t, err)
		assert.Zero(t, n)
	})
	require.NotNil(t, captured, "a run that announced nothing must still leave a job-ran audit row")
	assert.Equal(t, "admin_job.anomaly_alerts_run", captured.EventType)
	assert.Contains(t, captured.Description, "2 already announced by a concurrent run")
	require.NotNil(t, captured.UserID)
	assert.Equal(t, actorID, *captured.UserID)
}
