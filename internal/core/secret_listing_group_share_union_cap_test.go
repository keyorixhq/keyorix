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

// listTotal is the size of alice's whole no-role list (not just the first page).
func (f *floodWorld) listTotal(t *testing.T) (int64, error) {
	t.Helper()
	resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 1})
	if err != nil {
		return 0, err
	}
	return resp.Total, nil
}

func TestListReadableSecrets_UnionCapBoundary(t *testing.T) {
	const capN = maxShareViewBatchSize
	cases := []struct {
		name string
		// direct: secrets in P shared with alice; group: readable secrets in P shared to her
		// group; overlap: how many of the group's readable secrets are also direct;
		// unreadable: group shares on secrets in Q that she cannot read.
		direct, group, overlap, unreadable int
		want                               int // list size, or -1 for refused
	}{
		// A direct fetch of exactly the cap may be a truncated one (shareFetchMayBeTruncated),
		// so it is refused already at the cap; one below is listed.
		{name: "all direct, one below the cap", direct: capN - 1, want: capN - 1},
		{name: "all direct, at the cap", direct: capN, want: -1},
		{name: "all group, one below the cap", group: capN - 1, want: capN - 1},
		{name: "all group, at the cap", group: capN, want: capN},
		{name: "all group, one above the cap", group: capN + 1, want: -1},
		{name: "mixed 6000+4000, at the cap", direct: 6000, group: 4000, want: capN},
		{name: "mixed 6000+3999, one below the cap", direct: 6000, group: 3999, want: capN - 1},
		{name: "mixed 6000+4001, one above the cap", direct: 6000, group: 4001, want: -1},
		// The same secret shared directly and by group counts once: 6000 direct, 6000 by
		// group of which 2000 are also direct is a union of 10000.
		{name: "duplicates, union at the cap", direct: 6000, group: 6000, overlap: 2000, want: capN},
		{name: "duplicates, union one above the cap", direct: 6000, group: 6001, overlap: 2000, want: -1},
		// Group shares the member cannot read do not count toward the cap.
		{name: "unreadable group shares do not count", direct: 6000, group: 4000, unreadable: 5000, want: capN},
		{name: "unreadable shares do not rescue an over-cap readable set", direct: 6000, group: 4001, unreadable: 5000, want: -1},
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

					total, err := f.listTotal(t)
					if tc.want < 0 {
						require.ErrorIs(t, err, ErrShareListOverCap)
						return
					}
					require.NoError(t, err)
					require.EqualValues(t, tc.want, total)
				})
			}
		})
	}
}

// A group walk that reaches maxGroupShareScanRows refuses the list: an error, never a
// shorter list, and the text says what the operator can act on.
func TestListReadableSecrets_GroupWalkAtTheScanBoundFailsClosed(t *testing.T) {
	f := newFloodWorld(t, "sqlite")
	g := f.w.group()
	f.join(g)
	// One readable secret that the walk meets before the bound; a shorter list would
	// contain it.
	f.groupShares(g, f.secrets("ok", f.p, f.pEnv, 1))

	var next uint = 1 << 20 // share ids above any real row; the secrets they name do not exist
	pages := 0
	f.w.core.storage = hooked(f.w.core.storage, &storeHooks{
		ListSharesByGroupsPage: func(_ storage.Storage, _ context.Context, _ []uint, _ uint, _ int, _ time.Time) ([]*models.ShareRecord, error) {
			pages++
			p := make([]*models.ShareRecord, groupSharePageRows)
			for i := range p {
				p[i] = &models.ShareRecord{ID: next, SecretID: next, IsGroup: true, RecipientID: g.ID, Permission: "read"}
				next++
			}
			return p, nil
		},
	})

	resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
	require.ErrorIs(t, err, ErrShareListOverCap)
	require.Nil(t, resp, "an over-bound walk must not return a partial list")
	require.LessOrEqual(t, pages*groupSharePageRows, maxGroupShareScanRows+groupSharePageRows, "the walk stops at the bound")

	// Operator-readable: names the thing (a share list), the limit and the unit, and
	// carries no row, id or SQL.
	require.EqualError(t, err, "share list is over the cap of 10000 shares per request")
}
