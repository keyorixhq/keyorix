package core

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5289: under a project filter the group walk skips a group the caller belongs to only
// through a membership scoped to another project; such a membership cannot grant a
// secret in the filtered project, so its shares are not scanned, and a flood behind it
// cannot bound or slow the project view. Unscoped, the group is still walked: the
// membership grants in its own project.
func TestListSecretsWithSharingInfo_ProjectFilterSkipsGroupsScopedElsewhere(t *testing.T) {
	f := newFloodWorld(t, "sqlite")
	g := f.w.group()
	require.NoError(t, f.w.db.Create(&models.UserGroup{UserID: f.alice.ID, GroupID: g.ID, ProjectID: f.q.ID}).Error)
	f.groupShares(g, f.secrets("in-q", f.q, f.qEnv, 3))

	var walked [][]uint
	f.w.core.storage = hooked(f.w.core.storage, &storeHooks{
		ListSharesByGroupsPage: func(s storage.Storage, ctx context.Context, ids []uint, after uint, limit int, now time.Time) ([]*models.ShareRecord, error) {
			walked = append(walked, slices.Clone(ids))
			return s.ListSharesByGroupsPage(ctx, ids, after, limit, now)
		},
	})
	walksGroup := func() bool {
		for _, ids := range walked {
			if slices.Contains(ids, g.ID) {
				return true
			}
		}
		return false
	}

	p := f.p.ID
	_, err := f.w.core.ListSecretsWithSharingInfo(context.Background(), f.alice.ID, &models.SecretListFilter{ProjectID: &p, Page: 1, PageSize: 100})
	require.NoError(t, err)
	require.False(t, walksGroup(), "a group joined only for project q is not walked for a project-p list")

	walked = nil
	_, err = f.w.core.ListSecretsWithSharingInfo(context.Background(), f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
	require.NoError(t, err)
	require.True(t, walksGroup(), "unscoped, the q-scoped membership is walked: it grants in q")
}

// #5289: the owned fetch is bounded at listingMaxRows; a caller owning more used to get
// the first rows with nothing saying the rest were cut (the fetch total was discarded).
func TestListSecretsWithSharingInfo_OwnedFetchAtTheBoundIsTruncated(t *testing.T) {
	f := newFloodWorld(t, "sqlite")
	f.owner = f.alice
	f.secrets("mine", f.p, f.pEnv, 3)
	list := func(bound int) *models.SecretListResponse {
		f.w.core.listingMaxRowsOverride = bound
		resp, err := f.w.core.ListSecretsWithSharingInfo(context.Background(), f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
		require.NoError(t, err)
		return resp
	}

	cut := list(2)
	require.True(t, cut.Truncated, "three owned rows over a bound of two")
	require.Contains(t, cut.TruncatedReason, "owned secrets")

	whole := list(3)
	require.False(t, whole.Truncated, "a fetch that holds every owned row is complete")
	require.Empty(t, whole.TruncatedReason)
}
