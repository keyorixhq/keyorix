package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestListSCIMManagedGroupsPage_OnlySCIMManaged (#5363): the SCIM list page holds and
// counts only scim_managed groups, in ListGroupsPage's order, paged over that subset;
// native and soft-deleted groups are neither returned nor counted.
func TestListSCIMManagedGroupsPage_OnlySCIMManaged(t *testing.T) {
	t.Parallel()
	ls := newPartialSecretsDB(t, &models.Group{})
	ctx := context.Background()
	mk := func(name string, managed bool) *models.Group {
		g, err := ls.CreateGroup(ctx, &models.Group{Name: name, NameFolded: name, SCIMManaged: managed})
		require.NoError(t, err)
		return g
	}
	for i := range 3 {
		mk(fmt.Sprintf("native-%d", i), false)
	}
	b, a, c := mk("b-scim", true), mk("a-scim", true), mk("c-scim", true)
	gone := mk("d-scim-deleted", true)
	require.NoError(t, ls.DeleteGroup(ctx, gone.ID))

	names := func(gs []*models.Group) []string {
		var out []string
		for _, g := range gs {
			out = append(out, g.Name)
		}
		return out
	}
	page, total, err := ls.ListSCIMManagedGroupsPage(ctx, 0, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total, "only live SCIM-managed groups are counted")
	assert.Equal(t, []string{a.Name, b.Name, c.Name}, names(page))

	page, total, err = ls.ListSCIMManagedGroupsPage(ctx, 1, 1)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	assert.Equal(t, []string{b.Name}, names(page), "the offset counts SCIM-managed groups only")

	_, all, err := ls.ListGroupsPage(ctx, 0, 1)
	require.NoError(t, err)
	assert.EqualValues(t, 6, all, "premise: the native groups are live and listed natively")
}
