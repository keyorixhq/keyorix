package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// COMMUNITY-FIXES-3 item 3: a failed auto-rotation reaches a human on a default install
// (no notification channel configured) through the in-app bell, and the evaluation marks the
// secret so `keyorix rotation status` can say FAILED rather than OVERDUE.
func TestNotifyRotationFailures_DefaultInstallRaisesInAppAlertForProjectAdmins(t *testing.T) {
	c, db, _ := newRotationReminderCore(t)
	require.Nil(t, c.notificationSink, "a default install has no broadcast channel")
	ctx := context.Background()
	failed := map[uint]rotationFailureDetail{10: {SecretName: "db-password", Detail: "dial tcp 10.0.0.5:5432: secret-upstream-detail"}}

	c.notifyRotationFailures(ctx, 1, failed)

	var notes []models.Notification
	require.NoError(t, db.Where("type = ?", NotificationRotationFailed).Find(&notes).Error)
	require.Len(t, notes, 1, "the project admin is told; the viewer is not")
	assert.Equal(t, uint(5), notes[0].UserID)
	assert.Contains(t, notes[0].Message, "db-password")
	assert.NotContains(t, notes[0].Message, "secret-upstream-detail", "upstream error text stays out of the notification")
	assert.Equal(t, models.NotificationSeverityCritical, notes[0].Severity)

	// A standing unread alert is not repeated on the next scheduler run.
	c.notifyRotationFailures(ctx, 1, failed)
	var n int64
	require.NoError(t, db.Model(&models.Notification{}).Where("type = ?", NotificationRotationFailed).Count(&n).Error)
	assert.Equal(t, int64(1), n)

	// No failures, no alert.
	c.notifyRotationFailures(ctx, 1, nil)
	require.NoError(t, db.Model(&models.Notification{}).Where("type = ?", NotificationRotationFailed).Count(&n).Error)
	assert.Equal(t, int64(1), n)
}

func TestEvaluateRotationPolicies_MarksLastRotationFailed(t *testing.T) {
	c, db, now := newRotationReminderCore(t)
	ctx := context.Background()
	// Only an AutoRotate secret is ever attempted by the scheduler.
	require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", 10).Update("auto_rotate", true).Error)

	evals, err := c.EvaluateRotationPolicies(ctx, nil, nil)
	require.NoError(t, err)
	require.Len(t, evals, 1)
	assert.True(t, evals[0].IsOverdue)
	assert.False(t, evals[0].LastRotationFailed, "overdue with no failed attempt is plain overdue")

	failedAt := now.Add(-time.Hour)
	require.NoError(t, db.Model(&models.RotationPolicy{}).Where("name = ?", "30-day").
		Updates(map[string]any{"rotation_state": RotationStateFailed, "last_state_at": failedAt}).Error)
	evals, err = c.EvaluateRotationPolicies(ctx, nil, nil)
	require.NoError(t, err)
	require.Len(t, evals, 1)
	assert.True(t, evals[0].LastRotationFailed, "the scheduler tried after the last rotation and failed")

	// A failure older than the secret's last rotation does not explain today's lateness.
	old := now.AddDate(0, 0, -200)
	require.NoError(t, db.Model(&models.RotationPolicy{}).Where("name = ?", "30-day").Update("last_state_at", old).Error)
	evals, err = c.EvaluateRotationPolicies(ctx, nil, nil)
	require.NoError(t, err)
	require.Len(t, evals, 1)
	assert.False(t, evals[0].LastRotationFailed)
}
