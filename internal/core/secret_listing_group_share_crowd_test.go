package core

// secret_listing_group_share_crowd_test.go — #5289: a group flooded past the list
// bound degrades the list to a truncated one, but the walk took every group's shares
// in one id-ordered stream, so a flood written before a small group's shares used up
// the bound and the small group's secrets were never listed at all. The walk now takes
// the smaller groups first: a flood can cut only its own group's rows.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestListReadableSecrets_FloodedGroupDoesNotCrowdOutASmallGroup(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			f := newFloodWorld(t, backend)
			flood, small := f.w.group(), f.w.group()
			f.join(flood)
			f.join(small)
			// The flood is written first, so its shares hold the lower ids.
			f.groupShares(flood, f.secrets("flood", f.p, f.pEnv, maxShareViewBatchSize+1))
			viaSmall := f.secrets("small", f.p, f.pEnv, 2)
			f.groupShares(small, viaSmall)

			search := "small-"
			resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID,
				&models.SecretListFilter{Search: &search, Page: 1, PageSize: 100})
			require.NoError(t, err, "a flooded group must degrade the list, not fail it")
			require.True(t, resp.Truncated, "the flooded group is cut, so the list must say it is partial")
			require.Contains(t, resp.TruncatedReason, "shared through groups")
			var got []uint
			for _, s := range resp.Secrets {
				got = append(got, s.ID)
			}
			require.ElementsMatch(t, viaSmall, got, "the small group's secrets must be listed next to a flooded group")
		})
	}
}
