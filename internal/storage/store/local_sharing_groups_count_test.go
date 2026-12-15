package store

// local_sharing_groups_count_test.go — #5289: CountSharesByGroups orders the group share
// walk (smallest group first). It must count exactly the shares ListSharesByGroupsPage
// walks (the #402 soft-delete/expiry filter and is_group), per group, in one statement.
// Runs on SQLite and, with KEYORIX_TEST_PG_DSN set, PostgreSQL.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestCountSharesByGroups(t *testing.T) {
	for backend, ls := range newGroupsPageStores(t) {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now()
			past, future := now.Add(-time.Hour), now.Add(time.Hour)
			mk := func(recipient uint, isGroup bool, exp *time.Time) *models.ShareRecord {
				s := &models.ShareRecord{SecretID: 100, OwnerID: 10, RecipientID: recipient, IsGroup: isGroup, Permission: "read", ExpiresAt: exp}
				require.NoError(t, ls.db.Create(s).Error)
				return s
			}
			mk(1, true, nil)
			mk(1, true, &future)
			mk(1, true, &past) // expired: not counted
			mk(1, false, nil)  // a USER share with the same recipient id: not counted
			gone := mk(1, true, nil)
			require.NoError(t, ls.db.Delete(gone).Error) // soft-deleted: not counted
			mk(2, true, nil)
			mk(3, true, nil) // a group the caller did not ask for
			mk(4, true, &past)

			got, err := ls.CountSharesByGroups(ctx, []uint{1, 2, 4, 5}, now)
			require.NoError(t, err)
			require.Equal(t, map[uint]int64{1: 2, 2: 1}, got, "groups with no active share are absent")

			for _, g := range []uint{1, 2, 4, 5} {
				page, err := ls.ListSharesByGroupsPage(ctx, []uint{g}, 0, 100, now)
				require.NoError(t, err)
				require.EqualValues(t, len(page), got[g], "group %d: the count is the walk's row count", g)
			}

			none, err := ls.CountSharesByGroups(ctx, nil, now)
			require.NoError(t, err)
			require.Empty(t, none)
		})
	}
}
