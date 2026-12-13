// delete_role_ref_grant_cascade_test.go — T02: DeleteRole cascades the role's
// connect ref-grants (storage DeleteRole). A connector with ref-grants is scoped
// to the granted roles; with none it is open to every principal
// (connectRefAllowed). So deleting a role that holds every grant of a connector
// unscopes that connector: a widening, which must fail closed on an audit
// outage like DeleteConnectRefGrant's last-grant delete, not commit with its row
// owed as a revocation. A role delete that leaves every connector it touches
// scoped is a revocation and still commits under the outage.
package core

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// refGrantRole creates a custom role holding a ref-grant on connector, plus a
// grant of project_viewer on the same connector when keepScoped, so deleting the
// role leaves the connector scoped.
func refGrantRole(w *govWorld, tag, connector string, keepScoped bool) uint {
	w.t.Helper()
	name := "t02-" + tag
	role := models.Role{Name: name, NameFolded: name}
	require.NoError(w.t, w.f.dbA.Create(&role).Error)
	require.NoError(w.t, w.f.dbA.Create(&models.ConnectRefGrant{RoleID: role.ID, Connector: connector, RefPrefix: "a/"}).Error)
	if keepScoped {
		require.NoError(w.t, w.f.dbA.Create(&models.ConnectRefGrant{RoleID: w.viewerRoleID(), Connector: connector, RefPrefix: "b/"}).Error)
	}
	return role.ID
}

func deleteRoleRefGrantKinds() []govRowKind {
	kind := func(keepScoped bool) func(w *govWorld, tag string) govTarget {
		return func(w *govWorld, tag string) govTarget {
			connector := "t02-conn-" + tag
			id := refGrantRole(w, tag, connector, keepScoped)
			return govTarget{
				mutate:    func() error { return w.c.DeleteRole(w.ctx, w.f.adminID, id) },
				committed: func() bool { return w.count(&models.Role{}, "id = ?", id) == 0 },
				afterOutage: func() {
					want := int64(0)
					if !keepScoped {
						want = 1 // refused: the role's grant is still there, so the connector stays scoped
					}
					require.Equal(w.t, want, w.count(&models.ConnectRefGrant{}, "connector = ? AND ref_prefix = ?", connector, "a/"),
						"the role's ref-grant on %s", connector)
				},
			}
		}
	}
	return []govRowKind{
		// The role holds the connector's only grant: deleting it opens the connector.
		{name: "role-delete-unscopes-connector", eventType: EventRoleDeleted, setup: kind(false)},
		// Another role keeps a grant: the delete only revokes.
		{name: "role-delete-keeps-connector-scoped", eventType: EventRoleDeleted, owed: true, setup: kind(true)},
	}
}

func TestDeleteRole_RefGrantCascadeThatUnscopesAConnectorFailsClosed(t *testing.T) {
	runGovRowKinds(t, deleteRoleRefGrantKinds())
}

// TestDeleteRole_RefGrantCascadeRecordsTheUnscopedConnector: the committed delete
// says which connector it opened, in the connect ref-grant delete row a reader of
// that event type looks for, and says nothing for a connector that stays scoped.
// The role holds grants on both connectors, so its delete takes two
// connect-ref-grant keys in one transaction.
func TestDeleteRole_RefGrantCascadeRecordsTheUnscopedConnector(t *testing.T) {
	run := func(t *testing.T, w *govWorld) {
		opened := "t02-rec-open"
		scoped := "t02-rec-scoped"
		id := refGrantRole(w, "rec", opened, false)
		require.NoError(t, w.f.dbA.Create(&models.ConnectRefGrant{RoleID: id, Connector: scoped, RefPrefix: "a/"}).Error)
		require.NoError(t, w.f.dbA.Create(&models.ConnectRefGrant{RoleID: w.viewerRoleID(), Connector: scoped, RefPrefix: "b/"}).Error)
		require.NoError(t, w.c.DeleteRole(w.ctx, w.f.adminID, id))
		require.Zero(t, w.count(&models.ConnectRefGrant{}, "role_id = ?", id), "the cascade removed the role's grants")

		var events []models.AuditEvent
		require.NoError(t, w.f.dbA.Where("event_type = ?", EventConnectRefGrantDelete).Find(&events).Error)
		mentions := func(connector string) int {
			n := 0
			for _, e := range events {
				if strings.Contains(e.Description, fmt.Sprintf("connector %q has no ref-grants left", connector)) {
					n++
				}
			}
			return n
		}
		require.Equal(t, 1, mentions(opened), "the delete that opened %s records it", opened)
		require.Zero(t, mentions(scoped), "%s stays scoped", scoped)
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { run(t, newGovWorld(t, newCTAReview(t))) })
}
