// secret_acl_folder_walk_budget_test.go — FOLDER-LIST-TAILS-1: the walk's row budget,
// which is the new collectFolderDescendants signature, so it is its own file (the
// behavioural tests in secret_acl_folder_walk_test.go compile against the old code and
// can be run red there).
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The cap is shared by every folder grant of one listing, so many grants cannot each
// spend a full cap.
func TestCollectFolderDescendants_BudgetIsSharedAcrossGrants(t *testing.T) {
	t.Parallel()
	budget := 4
	// Walks of one shared budget: the first four spend it, the next finds none left and
	// reports truncation rather than reading on.
	w := newFolderWalkWorld(t, 0, 1) // one folder holding one leaf: 1 row per walk
	filter := &models.SecretListFilter{}
	for range 4 {
		_, truncated, err := w.c.collectFolderDescendants(context.Background(), w.root, filter, &budget)
		require.NoError(t, err)
		assert.False(t, truncated)
	}
	require.Zero(t, budget, "four walks of one row spend a budget of four")
	leaves, truncated, err := w.c.collectFolderDescendants(context.Background(), w.root, filter, &budget)
	require.NoError(t, err)
	assert.True(t, truncated, "an exhausted budget is truncation, not an empty folder")
	assert.Empty(t, leaves)
}
