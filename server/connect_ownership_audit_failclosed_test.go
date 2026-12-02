package main

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestResolveConnectorOwnership_AuditOutage_PersistsNoBinding (#4720): the
// first-boot binding and its audit event commit together. With audit_events
// refusing inserts, resolution fails (boot fails) and no binding is left: an
// authorization input is never persisted unaudited, and the next boot resolves
// the connector again. On main the binding persisted and the failed audit
// write was only a log line.
func TestResolveConnectorOwnership_AuditOutage_PersistsNoBinding(t *testing.T) {
	st, db := connectOwnershipResolutionStorage(t)
	ctx := context.Background()
	project, err := st.CreateProject(ctx, &models.Project{Name: "payments"})
	require.NoError(t, err)
	require.NoError(t, db.Exec("CREATE TRIGGER keyorix_test_audit_outage BEFORE INSERT ON audit_events FOR EACH ROW "+
		"BEGIN SELECT RAISE(ABORT, 'injected audit outage'); END").Error)
	connectors := []config.ConnectorConfig{{Name: "aws", Scope: "project", Project: "payments"}}

	ownership, err := resolveConnectorOwnership(ctx, st, connectors)
	require.Error(t, err, "an unaudited binding must fail boot")
	assert.Contains(t, err.Error(), "aws")
	assert.Contains(t, err.Error(), "injected audit outage")
	assert.NotContains(t, ownership, "aws")
	var n int64
	require.NoError(t, db.Model(&models.ConnectorProjectBinding{}).Where("connector = ?", "aws").Count(&n).Error)
	assert.Zero(t, n, "the binding must roll back with its audit event")

	// The outage over, the next boot binds and audits it.
	require.NoError(t, db.Exec("DROP TRIGGER keyorix_test_audit_outage").Error)
	ownership, err = resolveConnectorOwnership(ctx, st, connectors)
	require.NoError(t, err)
	assert.Equal(t, core.ConnectOwnership{Scope: "project", ProjectID: project.ID}, ownership["aws"])
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", core.EventConnectorProjectBindingCreate).Count(&n).Error)
	assert.EqualValues(t, 1, n)
}
