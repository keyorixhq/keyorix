package core

// secret_listing_group_share_flood_test.go — #5248: one user who shares a fetch-cap's
// worth of secrets to a group used to make every member's unscoped secret list fail with
// ErrShareListOverCap, because the cap counted the group's raw share rows (a fetch at the
// storage row cap is refused, as it may be truncated) before authorization decided which
// of them the member can read. The cap now counts what the member can read.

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

// floodWorld: alice is a member of project P (a role that grants nothing, so her list is
// the no-role tier 3) and not of project Q. Every secret shared to a group alice is in
// is readable by her only if it lives in P.
type floodWorld struct {
	w          *c4World
	owner      *models.User
	alice      *models.User
	p, q       *models.Project
	pEnv, qEnv *models.Environment
}

func newFloodWorld(t *testing.T, backend string) *floodWorld {
	t.Helper()
	w := newC4World(t, backend)
	empty := w.role(false)
	f := &floodWorld{w: w, owner: w.user(), alice: w.user(), p: w.project(), q: w.project()}
	f.pEnv, f.qEnv = w.env(f.p.ID), w.env(f.q.ID)
	require.NoError(t, w.db.Create(&models.UserRole{UserID: f.alice.ID, RoleID: empty.ID, ProjectID: f.p.ID}).Error)
	return f
}

// secrets creates n secrets in project p and returns their ids.
func (f *floodWorld) secrets(prefix string, p *models.Project, e *models.Environment, n int) []uint {
	f.w.t.Helper()
	now := time.Now()
	rows := make([]*models.SecretNode, n)
	for i := range rows {
		rows[i] = &models.SecretNode{Name: fmt.Sprintf("%s-%d", prefix, i), ProjectID: p.ID, EnvironmentID: e.ID, IsSecret: true,
			Type: "generic", Status: "active", OwnerID: f.owner.ID, CreatedAt: now, UpdatedAt: now}
	}
	require.NoError(f.w.t, f.w.db.CreateInBatches(rows, 100).Error)
	ids := make([]uint, n)
	for i, r := range rows {
		ids[i] = r.ID
	}
	return ids
}

// groupShares shares every secret to group g.
func (f *floodWorld) groupShares(g *models.Group, secretIDs []uint) {
	f.w.t.Helper()
	rows := make([]*models.ShareRecord, len(secretIDs))
	for i, id := range secretIDs {
		rows[i] = &models.ShareRecord{SecretID: id, OwnerID: f.owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}
	}
	require.NoError(f.w.t, f.w.db.CreateInBatches(rows, 500).Error)
}

func (f *floodWorld) join(g *models.Group) {
	f.w.t.Helper()
	require.NoError(f.w.t, f.w.db.Create(&models.UserGroup{UserID: f.alice.ID, GroupID: g.ID}).Error)
}

// listed is alice's no-role listing (tier 3 of ListReadableSecrets) as a set of secret ids.
func (f *floodWorld) listed(t *testing.T) (map[uint]bool, error) {
	t.Helper()
	resp, err := f.w.core.ListReadableSecrets(context.Background(), f.alice.ID, f.alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
	if err != nil {
		return nil, err
	}
	out := map[uint]bool{}
	for _, s := range resp.Secrets {
		out[s.ID] = true
	}
	return out, nil
}

// requireListEqualsGet: the listed set is exactly the set the single-secret read path
// allows, over every id in universe.
func (f *floodWorld) requireListEqualsGet(t *testing.T, listed map[uint]bool, universe []uint) {
	t.Helper()
	for _, id := range universe {
		_, gerr := f.w.core.GetSecretWithPermissionCheck(context.Background(), id, f.alice.ID)
		require.Equal(t, gerr == nil, listed[id], "secret %d: GET allows=%v, listed=%v (get_err=%v)", id, gerr == nil, listed[id], gerr)
	}
}

func TestListReadableSecrets_FloodedGroupDoesNotRefuseTheList(t *testing.T) {
	for _, backend := range c4Backends(t) {
		t.Run(backend, func(t *testing.T) {
			t.Run("10000 group shares, three readable", func(t *testing.T) {
				f := newFloodWorld(t, backend)
				g := f.w.group()
				f.join(g)
				readable := f.secrets("ok", f.p, f.pEnv, 3)
				unreadable := f.secrets("flood", f.q, f.qEnv, maxShareViewBatchSize-3)
				f.groupShares(g, append(append([]uint{}, readable...), unreadable...))

				listed, err := f.listed(t)
				require.NoError(t, err, "a flooded group must not make the member's list fail (#5248)")
				require.Len(t, listed, 3)
				f.requireListEqualsGet(t, listed, append(append([]uint{}, readable...), unreadable[:20]...))
			})

			t.Run("flooded group next to a small group and a direct share", func(t *testing.T) {
				f := newFloodWorld(t, backend)
				flood, small := f.w.group(), f.w.group()
				f.join(flood)
				f.join(small)
				unreadable := f.secrets("flood", f.q, f.qEnv, maxShareViewBatchSize)
				f.groupShares(flood, unreadable)
				viaSmall := f.secrets("small", f.p, f.pEnv, 2)
				f.groupShares(small, viaSmall)
				direct := f.secrets("direct", f.p, f.pEnv, 1)
				require.NoError(t, f.w.db.Create(&models.ShareRecord{SecretID: direct[0], OwnerID: f.owner.ID, RecipientID: f.alice.ID, Permission: "read"}).Error)

				listed, err := f.listed(t)
				require.NoError(t, err)
				require.Len(t, listed, 3)
				f.requireListEqualsGet(t, listed, append(append(append([]uint{}, viaSmall...), direct...), unreadable[:20]...))
			})

			t.Run("shares of the flooded group the member cannot read because of a project-scoped membership", func(t *testing.T) {
				f := newFloodWorld(t, backend)
				g := f.w.group()
				// alice's membership of g applies to project Q only; the secrets live in P.
				require.NoError(t, f.w.db.Create(&models.UserGroup{UserID: f.alice.ID, GroupID: g.ID, ProjectID: f.q.ID}).Error)
				inP := f.secrets("scoped-out", f.p, f.pEnv, maxShareViewBatchSize)
				f.groupShares(g, inP)

				listed, err := f.listed(t)
				require.NoError(t, err)
				require.Empty(t, listed)
				f.requireListEqualsGet(t, listed, inP[:20])
			})
		})
	}
}

// What still must refuse: more secrets the member CAN read than one list serves.
func TestListReadableSecrets_RefusesWhenTheReadableSetIsOverTheCap(t *testing.T) {
	f := newFloodWorld(t, "sqlite")
	g := f.w.group()
	f.join(g)
	f.groupShares(g, f.secrets("ok", f.p, f.pEnv, maxShareViewBatchSize+1))

	listed, err := f.listed(t)
	require.ErrorIs(t, err, ErrShareListOverCap)
	require.Nil(t, listed)
}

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
	t.Run("endless full pages hit the scan cap", func(t *testing.T) {
		c, _, _ := mustShare(t)
		var next uint = 1
		c.storage = hooked(c.storage, &storeHooks{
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
			ListSharesByGroupsPage: func(_ storage.Storage, _ context.Context, _ []uint, _ uint, _ int, _ time.Time) ([]*models.ShareRecord, error) {
				return full(1), nil
			},
		})
		err := c.forEachGroupSharePage(context.Background(), []uint{1}, func([]*models.ShareRecord) error { return nil })
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrShareListOverCap)
	})
}
