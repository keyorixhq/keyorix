package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestPurgeDeletedUsersBefore_ClearsColumnsAReusedIDWouldInherit (PURGE-USER-LEFTOVERS-1):
// the purge leaves no column through which whoever is later given the purged user's
// id would gain something. sod_policies.created_by lets its creator delete the SoD
// policy without being admin-tier; project_memberships.invited_by makes the inviter
// the recipient of the invitee's activation notice. Both are cleared to 0 for the
// purged user and kept for a live one. The rows are seeded by name, not from
// UserPurgeNullifies, so the test fails on a tree where the registry lacks them.
// Runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
func TestPurgeDeletedUsersBefore_ClearsColumnsAReusedIDWouldInherit(t *testing.T) {
	all := append([]any{&models.User{}, &models.UserRole{}, &models.UserGroup{}, &models.ShareRecord{},
		&models.PersonalAccessToken{}, &models.Session{}, &models.SecretACL{},
		&models.SoDPolicy{}, &models.ProjectMembership{}}, userPurgeCascadeModels()...)
	for _, be := range purgeBackends(t, all...) {
		t.Run(be.name, func(t *testing.T) {
			db := be.db
			gone := &models.User{Username: "gone", Email: "gone@example.com"}
			live := &models.User{Username: "live", Email: "live@example.com"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(live).Error)
			for _, uid := range []uint{gone.ID, live.ID} {
				require.NoError(t, db.Create(&models.SoDPolicy{Name: "p", PermissionA: "a", PermissionB: "b", CreatedBy: uid}).Error)
				// the invitee is a third user, so the membership itself is not cascaded
				require.NoError(t, db.Create(&models.ProjectMembership{ProjectID: 1, UserID: 9000 + uid, InvitedBy: uid}).Error)
			}
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", gone.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)

			n, err := NewLocalStorage(db).PurgeDeletedUsersBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			for _, c := range []struct{ table, column string }{
				{"sod_policies", "created_by"},
				{"project_memberships", "invited_by"},
			} {
				require.Zero(t, countPurgeRefRows(t, db, c.table, c.column+" = ?", gone.ID),
					"%s.%s still names the purged user: a reused id would inherit it", c.table, c.column)
				require.EqualValues(t, 1, countPurgeRefRows(t, db, c.table, c.column+" = 0"),
					"%s: the purged user's row must survive with %s cleared to 0", c.table, c.column)
				require.EqualValues(t, 1, countPurgeRefRows(t, db, c.table, c.column+" = ?", live.ID),
					"%s.%s: the live user's row keeps its value", c.table, c.column)
			}
		})
	}
}
