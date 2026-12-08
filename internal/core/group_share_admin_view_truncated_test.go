package core

// group_share_admin_view_truncated_test.go — ADMIN-LIST-TAILS-1: the admin views of one
// group (ListGroupShares, ListGroupSharedSecrets) read ListSharesByGroup, which cuts a
// group's shares off silently at the storage row cap. They gate nothing, so they show
// what the fetch returned and report truncated instead of passing it on as complete.
// Runs on SQLite and, with KEYORIX_TEST_PG_DSN set, PostgreSQL.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestListGroupViews_TruncatedAtTheStorageCap(t *testing.T) {
	ctx := context.Background()
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				shares    int
				truncated bool
			}{
				{"one below the cap is complete", maxShareViewBatchSize - 1, false},
				{"at the cap may be cut off", maxShareViewBatchSize, true},
				{"past the cap is cut off", maxShareViewBatchSize + 5, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f := newFloodWorld(t, backend)
					admin := f.w.user()
					require.NoError(t, f.w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: f.w.role(true).ID}).Error)
					g := f.w.group()
					base := f.secrets("s", f.p, f.pEnv, 3)
					ids := make([]uint, tc.shares)
					for i := range ids {
						ids[i] = base[i%len(base)]
					}
					f.groupShares(g, ids)

					shares, truncated, err := f.w.core.ListGroupShares(ctx, ActorTypeUser, admin.ID, g.ID)
					require.NoError(t, err)
					require.Equal(t, tc.truncated, truncated, "ListGroupShares truncated flag")
					require.Len(t, shares, min(tc.shares, maxShareViewBatchSize))

					secrets, truncated, err := f.w.core.ListGroupSharedSecrets(ctx, ActorTypeUser, admin.ID, g.ID)
					require.NoError(t, err)
					require.Equal(t, tc.truncated, truncated, "ListGroupSharedSecrets truncated flag")
					require.Len(t, secrets, len(base), "the secrets behind the shares that were returned, deduplicated")
				})
			}
		})
	}
}
