package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestPurgeDeletedUsersBefore_ClearsSecretOwnershipBeforeIDReuse (REVIEW-6037-DEEP-1
// M1): secret_nodes.owner_id is an authority grant (core requireLiveOwnerAuthority),
// not attribution. A purged owner's id left on the secret is inherited by the next
// user who gets that id, which a restore makes possible (sequences resync to
// max(id)). After the purge, the purged owner's secrets, live and soft-deleted,
// are ownerless (0); a survivor's secret keeps its owner; and a user created with
// the purged id owns nothing.
func TestPurgeDeletedUsersBefore_ClearsSecretOwnershipBeforeIDReuse(t *testing.T) {
	all := append([]any{&models.User{}, &models.UserRole{}, &models.UserGroup{}, &models.ShareRecord{},
		&models.PersonalAccessToken{}, &models.Session{}, &models.SecretACL{}, &models.SecretNode{}},
		userPurgeCascadeModels()...)
	for _, be := range purgeBackends(t, all...) {
		t.Run(be.name, func(t *testing.T) {
			db := be.db
			gone := &models.User{Username: "gone", Email: "gone@example.com"}
			live := &models.User{Username: "live", Email: "live@example.com"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(live).Error)

			goneLive := &models.SecretNode{Name: "gone-live", ProjectID: 1, EnvironmentID: 1, OwnerID: gone.ID}
			goneDeleted := &models.SecretNode{Name: "gone-deleted", ProjectID: 1, EnvironmentID: 1, OwnerID: gone.ID}
			kept := &models.SecretNode{Name: "kept", ProjectID: 1, EnvironmentID: 1, OwnerID: live.ID}
			for _, s := range []*models.SecretNode{goneLive, goneDeleted, kept} {
				require.NoError(t, db.Create(s).Error)
			}
			require.NoError(t, db.Delete(goneDeleted).Error) // soft delete: restorable later

			require.NoError(t, db.Model(&models.User{}).Where("id = ?", gone.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
			n, err := NewLocalStorage(db).PurgeDeletedUsersBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			owner := func(id uint) uint {
				var s models.SecretNode
				require.NoError(t, db.Unscoped().First(&s, id).Error)
				return s.OwnerID
			}
			require.Zero(t, owner(goneLive.ID), "the purged owner's live secret must become ownerless")
			require.Zero(t, owner(goneDeleted.ID), "the purged owner's soft-deleted secret must become ownerless")
			require.Equal(t, live.ID, owner(kept.ID), "a surviving owner's secret keeps its owner")

			// The id comes back, as after a restore that resyncs the sequence.
			reused := &models.User{ID: gone.ID, Username: "reused", Email: "reused@example.com"}
			require.NoError(t, db.Create(reused).Error)
			var inherited int64
			require.NoError(t, db.Unscoped().Model(&models.SecretNode{}).
				Where("owner_id = ?", reused.ID).Count(&inherited).Error)
			require.Zero(t, inherited, "a user who reuses the purged id must not own the purged user's secrets")
		})
	}
}
