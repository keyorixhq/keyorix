package core

// secret_listing_group_share_paging_test.go — #5248: the walk over the member's group
// shares (forEachGroupSharePage): paging keeps the highest level of a secret whose
// shares are pages apart, one query serves all the groups, and the walk is bounded.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A secret shared to two groups keeps the highest level even when its two shares are
// pages apart in the walk (the first page ends before the second share is seen).
func TestListReadableSecrets_GroupSharePermissionAcrossPages(t *testing.T) {
	f := newFloodWorld(t, "sqlite")
	a, b := f.w.group(), f.w.group()
	f.join(a)
	f.join(b)
	s := f.secrets("both", f.p, f.pEnv, 1)
	f.groupShares(a, s) // read, the lowest share id
	filler := f.secrets("filler", f.q, f.qEnv, groupSharePageRows)
	f.groupShares(a, filler) // pushes the next share onto the second page
	require.NoError(t, f.w.db.Create(&models.ShareRecord{SecretID: s[0], OwnerID: f.owner.ID, RecipientID: b.ID, IsGroup: true, Permission: "write"}).Error)

	resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
	require.NoError(t, err)
	require.Len(t, resp.Secrets, 1)
	require.Equal(t, s[0], resp.Secrets[0].ID)
	require.Equal(t, "write", resp.Secrets[0].UserPermission)
}

// L3: the member's groups are fetched with one share query, however many groups there are.
func TestListReadableSecrets_GroupSharesAreOneQueryForAllGroups(t *testing.T) {
	for _, nGroups := range []int{1, 6} {
		t.Run(fmt.Sprintf("%d groups", nGroups), func(t *testing.T) {
			f := newFloodWorld(t, "sqlite")
			for range nGroups {
				g := f.w.group()
				f.join(g)
				f.groupShares(g, f.secrets("s", f.p, f.pEnv, 2))
			}
			var groupShareQueries int
			require.NoError(t, f.w.db.Callback().Query().After("gorm:query").Register("count_group_share_queries", func(tx *gorm.DB) {
				sql := tx.Statement.SQL.String()
				if strings.Contains(sql, "share_records") && strings.Contains(sql, "recipient_id IN") {
					groupShareQueries++
				}
			}))

			resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
			require.NoError(t, err)
			require.Len(t, resp.Secrets, 2*nGroups)
			require.Equal(t, 1, groupShareQueries, "one batched, paged group share query for %d groups, not one per group", nGroups)
		})
	}
}

func TestForEachGroupSharePage_StopsAtTheScanCapAndOnAStuckCursor(t *testing.T) {
	full := func(first uint) []*models.ShareRecord {
		out := make([]*models.ShareRecord, groupSharePageRows)
		for i := range out {
			out[i] = &models.ShareRecord{ID: first + uint(i), IsGroup: true}
		}
		return out
	}
	// The walk skips a group CountSharesByGroups reports empty, so the hooks that fake
	// the pages report group 1 as holding shares.
	nonEmpty := func(_ storage.Storage, _ context.Context, _ []uint, _ time.Time) (map[uint]int64, error) {
		return map[uint]int64{1: groupSharePageRows}, nil
	}
	t.Run("endless full pages hit the scan cap", func(t *testing.T) {
		c, _, _ := mustShare(t)
		var next uint = 1
		c.storage = hooked(c.storage, &storeHooks{
			CountSharesByGroups: nonEmpty,
			ListSharesByGroupsPage: func(_ storage.Storage, _ context.Context, _ []uint, _ uint, _ int, _ time.Time) ([]*models.ShareRecord, error) {
				p := full(next)
				next += uint(len(p))
				return p, nil
			},
		})
		rows := 0
		err := c.forEachGroupSharePage(context.Background(), []uint{1}, func(p []*models.ShareRecord) error { rows += len(p); return nil })
		require.ErrorIs(t, err, ErrShareListOverCap)
		require.LessOrEqual(t, rows, maxGroupShareScanRows)
	})
	t.Run("a page that does not advance is an error, not a loop", func(t *testing.T) {
		c, _, _ := mustShare(t)
		c.storage = hooked(c.storage, &storeHooks{
			CountSharesByGroups: nonEmpty,
			ListSharesByGroupsPage: func(_ storage.Storage, _ context.Context, _ []uint, _ uint, _ int, _ time.Time) ([]*models.ShareRecord, error) {
				return full(1), nil
			},
		})
		err := c.forEachGroupSharePage(context.Background(), []uint{1}, func([]*models.ShareRecord) error { return nil })
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrShareListOverCap)
	})
}
