package core

// secret_listing_group_share_order_test.go — #5289: groupShareWalkBatches orders the
// group share walk smallest group first, drops groups with no active share, and packs
// small groups into one page-sized batch; the counts are one query per listBatchSize
// groups, never one per group.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestGroupShareWalkBatches_SmallestFirstPackedByPage(t *testing.T) {
	c, _, _ := mustShare(t)
	counts := map[uint]int64{10: 6000, 11: 1, 12: 3000, 13: 2000, 15: 3000}
	var calls [][]uint
	c.storage = hooked(c.storage, &storeHooks{
		CountSharesByGroups: func(_ storage.Storage, _ context.Context, ids []uint, _ time.Time) (map[uint]int64, error) {
			calls = append(calls, ids)
			out := map[uint]int64{}
			for _, id := range ids {
				if n := counts[id]; n > 0 {
					out[id] = n
				}
			}
			return out, nil
		},
	})

	got, err := c.groupShareWalkBatches(context.Background(), []uint{10, 11, 12, 13, 14, 15}, time.Now())
	require.NoError(t, err)
	// 11 (1) + 13 (2000) fit one page; 12 and 15 (3000 each, ties by id) do not fit
	// together; 10 (6000) is over a page and alone; 14 has no share and is dropped.
	require.Equal(t, [][]uint{{11, 13}, {12}, {15}, {10}}, got)
	require.Len(t, calls, 1, "one count query for every group, not one per group")

	calls = nil
	many := make([]uint, listBatchSize+1)
	for i := range many {
		many[i] = uint(1000 + i)
	}
	_, err = c.groupShareWalkBatches(context.Background(), many, time.Now())
	require.NoError(t, err)
	require.Len(t, calls, 2, "counts are fetched per listBatchSize groups")
}

func TestGroupShareWalkBatches_CountErrorFailsTheWalk(t *testing.T) {
	c, _, _ := mustShare(t)
	boom := errors.New("count failed")
	c.storage = hooked(c.storage, &storeHooks{
		CountSharesByGroups: func(storage.Storage, context.Context, []uint, time.Time) (map[uint]int64, error) {
			return nil, boom
		},
	})
	err := c.forEachGroupSharePage(context.Background(), []uint{1}, func(p []*models.ShareRecord) error { return nil })
	require.ErrorIs(t, err, boom, "a failed count fails the walk; it must not read as no shares")
}
