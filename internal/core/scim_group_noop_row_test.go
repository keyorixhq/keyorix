package core

// scim_group_noop_row_test.go — AUDIT-ROWS-TAILS-2 item 1 (sweep of #5446). The
// scim.group_updated row said "+N/-M members" from the REQUESTED ids, and PUT
// wrote its row whatever it changed: adding an existing member reported +1, and a
// PATCH or PUT that changed nothing was recorded as a change. The native paths
// (group.member_added / group.member_removed, INV-CORE-group-member-*-row-only-on-*)
// write no row for such a call; SCIM follows: the row counts the inserts and
// deletes the transaction made, and a request that changed nothing writes none.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	noopSCIMGroupID  uint = 61
	noopSCIMMemberA  uint = 62 // in the group
	noopSCIMMemberB  uint = 63 // in the group
	noopSCIMOutsider uint = 64 // SCIM-managed, not in the group
)

func seedNoopSCIMGroup(t *testing.T, db *gorm.DB) {
	t.Helper()
	for _, id := range []uint{noopSCIMMemberA, noopSCIMMemberB, noopSCIMOutsider} {
		name := "noop-scim-" + string(rune('a'+id-noopSCIMMemberA))
		require.NoError(t, db.Create(&models.User{ID: id, Username: name, ExternalID: "00u-" + name, IsActive: true, AccountState: AccountActive}).Error)
	}
	require.NoError(t, db.Create(&models.Group{ID: noopSCIMGroupID, Name: "noop-scim", NameFolded: "noop-scim", SCIMManaged: true}).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: noopSCIMMemberA, GroupID: noopSCIMGroupID}).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: noopSCIMMemberB, GroupID: noopSCIMGroupID}).Error)
}

func scimUpdatedRows(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", EventSCIMGroupUpdated).Order("id").Find(&rows).Error)
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Description)
	}
	return out
}

// An add of an existing member and a removal of a non-member change nothing: the
// request succeeds and writes no row.
func TestSCIMGroupPatch_NoEffectiveChange_NoRow(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedNoopSCIMGroup(t, db)
		_, err := c.PatchSCIMGroup(context.Background(), 0, noopSCIMGroupID, nil, []uint{noopSCIMMemberA}, []uint{noopSCIMOutsider})
		require.NoError(t, err)
		assert.Empty(t, scimUpdatedRows(t, db), "adding a member and removing a non-member changed nothing: no row")
		assert.EqualValues(t, 2, scimGroupMemberCount(t, c, noopSCIMGroupID))
	})
}

// The row counts the effective inserts and deletes: an existing member in the add
// list, a repeated id and a non-member in the remove list are not counted. (A request
// that both adds and removes for real is a split request with one row per commit,
// below.)
func TestSCIMGroupPatch_RowCountsEffectiveChanges(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedNoopSCIMGroup(t, db)
		ctx := context.Background()
		_, err := c.PatchSCIMGroup(ctx, 0, noopSCIMGroupID, nil, nil, []uint{noopSCIMMemberB, noopSCIMMemberB, noopSCIMOutsider})
		require.NoError(t, err)
		_, err = c.PatchSCIMGroup(ctx, 0, noopSCIMGroupID, nil, []uint{noopSCIMMemberA, noopSCIMOutsider, noopSCIMOutsider}, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"SCIM patched group 61 (+0/-1 members)",
			"SCIM patched group 61 (+1/-0 members)",
		}, scimUpdatedRows(t, db))
	})
}

// A removal that changes something plus an add of an existing member is a split
// request: the owed removal row is written, and the adds commit nothing, so they
// write no second row.
func TestSCIMGroupPatch_SplitWithNoEffectiveAdd_OnlyRemovalRow(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedNoopSCIMGroup(t, db)
		_, err := c.PatchSCIMGroup(context.Background(), 0, noopSCIMGroupID, nil, []uint{noopSCIMMemberA}, []uint{noopSCIMMemberB})
		require.NoError(t, err)
		assert.Equal(t, []string{"SCIM patched group 61 (-1 members)"}, scimUpdatedRows(t, db))
		assert.EqualValues(t, 1, scimGroupMemberCount(t, c, noopSCIMGroupID))
	})
}

// A PUT whose member set is the current set changes nothing and writes no row; one
// that adds a member does.
func TestSCIMGroupReplace_NoEffectiveChange_NoRow(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedNoopSCIMGroup(t, db)
		ctx := context.Background()
		_, err := c.ReplaceSCIMGroup(ctx, 0, noopSCIMGroupID, "", []uint{noopSCIMMemberA, noopSCIMMemberB})
		require.NoError(t, err)
		assert.Empty(t, scimUpdatedRows(t, db), "a PUT of the current member set changed nothing: no row")

		_, err = c.ReplaceSCIMGroup(ctx, 0, noopSCIMGroupID, "", []uint{noopSCIMMemberA, noopSCIMMemberB, noopSCIMOutsider})
		require.NoError(t, err)
		assert.Equal(t, []string{"SCIM replaced group 61 (members=3)"}, scimUpdatedRows(t, db))
	})
}

// An id named twice in a create is one membership; the provisioned row counts it once.
func TestSCIMGroupProvision_DuplicateMemberIDCountedOnce(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedNoopSCIMGroup(t, db)
		_, err := c.ProvisionSCIMGroup(context.Background(), 0, "noop-scim-new", []uint{noopSCIMOutsider, noopSCIMOutsider})
		require.NoError(t, err)
		var n int64
		require.NoError(t, db.Model(&models.AuditEvent{}).
			Where("event_type = ? AND description LIKE ?", EventSCIMGroupProvisioned, "%with 1 member(s)").Count(&n).Error)
		assert.EqualValues(t, 1, n)
	})
}
