package core

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestDynamicSecretConfigCreated_RowNamesTheActor pins that the config_created
// audit row carries the caller, as the sibling admin_dsn rows do.
func TestDynamicSecretConfigCreated_RowNamesTheActor(t *testing.T) {
	w := newGovWorld(t, newCTAReviewSQLite(t))
	cfg := w.dynConfig("actor")

	var ev models.AuditEvent
	require.NoError(t, w.f.dbA.Where("event_type = ? AND project_id = ?", "dynamic_secret.config_created", cfg.ProjectID).
		Order("id DESC").First(&ev).Error)
	require.NotNil(t, ev.UserID, "the config_created row must name the actor")
	require.Equal(t, w.f.adminID, *ev.UserID)
}
