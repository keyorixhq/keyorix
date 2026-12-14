package core

// secret_listing_group_share_union_cap_test.go — the union cap of the member's secret
// list (direct + group-shared readable secrets, maxShareViewBatchSize) at its boundary,
// and the group walk's scan bound, end to end through ListReadableSecrets. The cap is a
// const with no test seam, so the boundary cases insert the real rows (as the flood
// tests do).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// directShares shares every secret with alice herself (a direct, non-group share).
func (f *floodWorld) directShares(secretIDs []uint) {
	f.w.t.Helper()
	rows := make([]*models.ShareRecord, len(secretIDs))
	for i, id := range secretIDs {
		rows[i] = &models.ShareRecord{SecretID: id, OwnerID: f.owner.ID, RecipientID: f.alice.ID, Permission: "read"}
	}
	require.NoError(f.w.t, f.w.db.CreateInBatches(rows, 500).Error)
}

// listTotal is the size of alice's whole no-role list (not just the first page), and
// whether the list says it is partial.
func (f *floodWorld) listTotal(t *testing.T) (int64, bool, error) {
	t.Helper()
	resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 1})
	if err != nil {
		return 0, false, err
	}
	return resp.Total, resp.Truncated, nil
}

func TestListReadableSecrets_UnionCapBoundary(t *testing.T) {
	const capN = maxShareViewBatchSize
	cases := []struct {
		name string
		// direct: secrets in P shared with alice; group: readable secrets in P shared to her
		// group; overlap: how many of the group's readable secrets are also direct;
		// unreadable: group shares on secrets in Q that she cannot read.
		direct, group, overlap, unreadable int
		want                               int  // list size, or -1 for refused
		truncated                          bool // the list is cut at the cap and says so (#5289)
	}{
		// A direct fetch of exactly the cap may be a truncated one (shareFetchMayBeTruncated),
		// so it is refused already at the cap; one below is listed.
		{name: "all direct, one below the cap", direct: capN - 1, want: capN - 1},
		{name: "all direct, at the cap", direct: capN, want: -1},
		{name: "all group, one below the cap", group: capN - 1, want: capN - 1},
		{name: "all group, at the cap", group: capN, want: capN},
		// Over the cap through groups the list degrades: the first capN readable secrets,
		// marked truncated (#5289). It used to be refused, so one group flooded with
		// readable shares failed every member's list.
		{name: "all group, one above the cap", group: capN + 1, want: capN, truncated: true},
		{name: "mixed 6000+4000, at the cap", direct: 6000, group: 4000, want: capN},
		{name: "mixed 6000+3999, one below the cap", direct: 6000, group: 3999, want: capN - 1},
		{name: "mixed 6000+4001, one above the cap", direct: 6000, group: 4001, want: capN, truncated: true},
		// The same secret shared directly and by group counts once: 6000 direct, 6000 by
		// group of which 2000 are also direct is a union of 10000.
		{name: "duplicates, union at the cap", direct: 6000, group: 6000, overlap: 2000, want: capN},
		{name: "duplicates, union one above the cap", direct: 6000, group: 6001, overlap: 2000, want: capN, truncated: true},
		// Group shares the member cannot read do not count toward the cap.
		{name: "unreadable group shares do not count", direct: 6000, group: 4000, unreadable: 5000, want: capN},
		{name: "unreadable shares do not rescue an over-cap readable set", direct: 6000, group: 4001, unreadable: 5000, want: capN, truncated: true},
	}
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					f := newFloodWorld(t, backend)
					g := f.w.group()
					f.join(g)
					direct := f.secrets("direct", f.p, f.pEnv, tc.direct)
					viaGroup := append([]uint{}, direct[:tc.overlap]...)
					viaGroup = append(viaGroup, f.secrets("group", f.p, f.pEnv, tc.group-tc.overlap)...)
					f.directShares(direct)
					f.groupShares(g, viaGroup)
					f.groupShares(g, f.secrets("flood", f.q, f.qEnv, tc.unreadable))

					total, truncated, err := f.listTotal(t)
					if tc.want < 0 {
						require.ErrorIs(t, err, ErrShareListOverCap)
						return
					}
					require.NoError(t, err)
					require.EqualValues(t, tc.want, total)
					require.Equal(t, tc.truncated, truncated, "a list cut at the cap says so, a complete one does not")
				})
			}
		})
	}
}

// A group walk that reaches maxGroupShareScanRows degrades the list (#5289): what the
// walk decided before the bound is listed and the list is marked truncated, with a
// reason that names the bound; the walk stops at the bound. It used to refuse the list,
// so anyone able to share that many rows with a group failed every member's list.
func TestListReadableSecrets_GroupWalkAtTheScanBoundDegrades(t *testing.T) {
	f := newFloodWorld(t, "sqlite")
	g := f.w.group()
	f.join(g)
	// One readable secret that the walk meets on its first page, before the bound.
	ok := f.secrets("ok", f.p, f.pEnv, 1)
	f.groupShares(g, ok)

	var next uint = 1 << 20 // share ids above any real row; the secrets they name do not exist
	pages := 0
	f.w.core.storage = hooked(f.w.core.storage, &storeHooks{
		ListSharesByGroupsPage: func(s storage.Storage, ctx context.Context, ids []uint, after uint, limit int, now time.Time) ([]*models.ShareRecord, error) {
			pages++
			var p []*models.ShareRecord
			if after == 0 {
				real, err := s.ListSharesByGroupsPage(ctx, ids, after, limit, now)
				if err != nil {
					return nil, err
				}
				p = append(p, real...)
			}
			for len(p) < groupSharePageRows {
				p = append(p, &models.ShareRecord{ID: next, SecretID: next, IsGroup: true, RecipientID: g.ID, Permission: "read"})
				next++
			}
			return p, nil
		},
	})

	resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
	require.NoError(t, err, "an over-bound group walk must not fail the member's list")
	require.True(t, resp.Truncated, "the partial list says so")
	require.Contains(t, resp.TruncatedReason, "shared through groups")
	require.Len(t, resp.Secrets, 1)
	require.Equal(t, ok[0], resp.Secrets[0].ID, "what the walk decided before the bound is listed")
	require.LessOrEqual(t, pages*groupSharePageRows, maxGroupShareScanRows+groupSharePageRows, "the walk stops at the bound")
}
