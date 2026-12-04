package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// MarkAnomalyAlertAlerted is a compare-and-set (#5039): the first call claims the
// alert, a second call on the same id and a call on a missing id both return
// ErrAnomalyAlertAlreadyAlerted, so the caller announces nothing for them.
func TestMarkAnomalyAlertAlerted_IsACompareAndSet(t *testing.T) {
	ctx := context.Background()
	ls := newAnomalyTestStore(t)
	require.NoError(t, ls.CreateAnomalyAlert(ctx, &models.AnomalyAlert{
		SecretNodeID: 1, AlertType: "new_ip", Severity: "high", AccessedBy: "alice",
		IPAddress: "198.51.100.7", DetectedAt: time.Now().UTC(),
	}))
	alerts, err := ls.ListUnalertedAnomalyAlerts(ctx)
	require.NoError(t, err)
	require.Len(t, alerts, 1)
	id := alerts[0].ID

	require.NoError(t, ls.MarkAnomalyAlertAlerted(ctx, id), "the first mark claims the alert")
	require.ErrorIs(t, ls.MarkAnomalyAlertAlerted(ctx, id), storage.ErrAnomalyAlertAlreadyAlerted,
		"a second mark must not claim an already-alerted alert again")
	require.ErrorIs(t, ls.MarkAnomalyAlertAlerted(ctx, id+1000), storage.ErrAnomalyAlertAlreadyAlerted,
		"a missing alert is not claimable")

	var cur models.AnomalyAlert
	require.NoError(t, ls.db.First(&cur, id).Error)
	require.True(t, cur.Alerted)
}
