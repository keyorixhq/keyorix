package store

// local_sharing_groups_page_test.go — #5248: ListSharesByGroupsPage is the batched, paged
// replacement of one ListSharesByGroup query per group. It must agree with
// ListSharesByGroup on which shares are active (the #402 soft-delete/expiry filter and
// is_group), cover every group in one statement, and walk to the end in id order
// without the silent cut-off at maxUnboundedListRows. Runs on SQLite and, with
// KEYORIX_TEST_PG_DSN set, PostgreSQL.

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

func newGroupsPageStores(t *testing.T) map[string]*LocalStorage {
	t.Helper()
	out := map[string]*LocalStorage{"sqlite": newS29Store(t, sharingModels...)}
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Log("KEYORIX_TEST_PG_DSN not set: PostgreSQL leg skipped")
		return out
	}
	const schema = "groupspage_test"
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, admin.Exec("DROP SCHEMA IF EXISTS "+schema+" CASCADE").Error)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
		if sqlDB, e := admin.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	db, err := gorm.Open(postgres.Open(pgdsn.PGSearchPathDSN(dsn, schema)), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(sharingModels...))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	out["postgres"] = NewLocalStorage(db)
	return out
}

func shareIDs(shares []*models.ShareRecord) []uint {
	ids := make([]uint, len(shares))
	for i, s := range shares {
		ids[i] = s.ID
	}
	return ids
}

func TestListSharesByGroupsPage(t *testing.T) {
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
			a1 := mk(1, true, nil)     // group 1
			b1 := mk(2, true, &future) // group 2, not yet expired
			a2 := mk(1, true, nil)
			mk(1, true, &past) // expired: excluded
			mk(1, false, nil)  // a USER share with the same recipient id: excluded
			mk(3, true, nil)   // a group the caller did not ask for: excluded
			gone := mk(1, true, nil)
			require.NoError(t, ls.db.Delete(gone).Error) // soft-deleted: excluded
			a3 := mk(2, true, nil)

			want := []uint{a1.ID, b1.ID, a2.ID, a3.ID}

			// One statement for both groups, in id order, the same set the per-group query gives.
			all, err := ls.ListSharesByGroupsPage(ctx, []uint{1, 2}, 0, 100, now)
			require.NoError(t, err)
			require.Equal(t, want, shareIDs(all))
			g1, err := ls.ListSharesByGroup(ctx, 1, now)
			require.NoError(t, err)
			g2, err := ls.ListSharesByGroup(ctx, 2, now)
			require.NoError(t, err)
			require.ElementsMatch(t, shareIDs(all), append(shareIDs(g1), shareIDs(g2)...))

			// Paging: pages of two walk the whole set, the last page is short.
			p1, err := ls.ListSharesByGroupsPage(ctx, []uint{1, 2}, 0, 2, now)
			require.NoError(t, err)
			require.Equal(t, want[:2], shareIDs(p1))
			p2, err := ls.ListSharesByGroupsPage(ctx, []uint{1, 2}, p1[1].ID, 2, now)
			require.NoError(t, err)
			require.Equal(t, want[2:], shareIDs(p2))
			p3, err := ls.ListSharesByGroupsPage(ctx, []uint{1, 2}, p2[1].ID, 2, now)
			require.NoError(t, err)
			require.Empty(t, p3)

			// No groups: no query, no rows. A non-positive or oversized limit is clamped, not an error.
			none, err := ls.ListSharesByGroupsPage(ctx, nil, 0, 10, now)
			require.NoError(t, err)
			require.Empty(t, none)
			clamped, err := ls.ListSharesByGroupsPage(ctx, []uint{1, 2}, 0, 0, now)
			require.NoError(t, err)
			require.Equal(t, want, shareIDs(clamped))
		})
	}
}

// Past the storage row cap: ListSharesByGroup cuts a group's shares off at
// maxUnboundedListRows, the paged walk does not.
func TestListSharesByGroupsPage_WalksPastTheRowCap(t *testing.T) {
	ls := newS29Store(t, sharingModels...)
	const total = maxUnboundedListRows + 7
	rows := make([]*models.ShareRecord, total)
	for i := range rows {
		rows[i] = &models.ShareRecord{SecretID: uint(i + 1), OwnerID: 10, RecipientID: 1, IsGroup: true, Permission: "read"}
	}
	require.NoError(t, ls.db.CreateInBatches(rows, 500).Error)
	ctx := context.Background()
	now := time.Now()

	capped, err := ls.ListSharesByGroup(ctx, 1, now)
	require.NoError(t, err)
	require.Len(t, capped, maxUnboundedListRows, "the per-group query is cut off at the cap")

	var seen, after uint
	for {
		page, err := ls.ListSharesByGroupsPage(ctx, []uint{1}, after, 3000, now)
		require.NoError(t, err)
		for _, s := range page {
			require.Greater(t, s.ID, after, "pages are in ascending id order")
			after = s.ID
			seen++
		}
		if len(page) < 3000 {
			break
		}
	}
	require.EqualValues(t, total, seen, "the paged walk sees every share")
}
