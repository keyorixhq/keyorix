// secret_acl_folder_walk_test.go — FOLDER-LIST-TAILS-1: the expansion of a folder ACL
// grant into its descendant secrets (collectFolderDescendants) reads the tree one
// storage query per level, not per folder; it is bounded and says so when a bound
// cuts it (SecretListResponse.Truncated); and a storage fault fails the listing as a
// typed ErrStorageReadUnavailable instead of reading as an empty folder.
package core

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// folderWalkWorld is the ACL fixture plus a folder tree the grantee holds a folder
// grant on: root, with fanout sub-folders per folder down to levels folder levels
// (root is level 1), and one leaf secret in every folder.
type folderWalkWorld struct {
	c       *KeyorixCore
	aliceID uint
	root    uint
	folders int
	leaves  int
}

func newFolderWalkWorld(t *testing.T, fanout, levels int) *folderWalkWorld {
	t.Helper()
	c, projectID, aliceID, actorID, secretID := grantACLMemberFixture(t)
	ctx := context.Background()
	target, err := c.storage.GetSecret(ctx, secretID)
	require.NoError(t, err)

	w := &folderWalkWorld{c: c, aliceID: aliceID}
	mk := func(name string, parent *uint, isSecret bool) uint {
		n, cerr := c.storage.CreateSecret(ctx, &models.SecretNode{
			Name: name, ProjectID: projectID, EnvironmentID: target.EnvironmentID, ParentID: parent,
			Type: "generic", IsSecret: isSecret, Status: "active", Classification: "internal", OwnerID: actorID,
		})
		require.NoError(t, cerr)
		return n.ID
	}
	var build func(name string, parent *uint, level int) uint
	build = func(name string, parent *uint, level int) uint {
		id := mk(name, parent, false)
		w.folders++
		mk(name+"-leaf", &id, true)
		w.leaves++
		if level < levels {
			for i := range fanout {
				build(fmt.Sprintf("%s-%d", name, i), &id, level+1)
			}
		}
		return id
	}
	w.root = build("f", nil, 1)
	require.NoError(t, c.GrantSecretACL(ctx, actorID, w.root, aliceID, []string{"secrets.read"}))
	return w
}

func (w *folderWalkWorld) list(t *testing.T, c *KeyorixCore) *models.SecretListResponse {
	t.Helper()
	resp, err := c.ListSecretsWithSharingInfo(context.Background(), w.aliceID, &models.SecretListFilter{Page: 1, PageSize: 1000})
	require.NoError(t, err)
	return resp
}

func listSecretsCalls(fs *faultstorage.FaultyStorage) int {
	n := 0
	for _, call := range fs.Calls() {
		if call.Method == "ListSecrets" {
			n++
		}
	}
	return n
}

// The grantee lists every leaf under the folder, at any depth, and the tree is read in
// a number of storage queries bounded by its DEPTH, not by its folder count: 40 folders
// in 4 levels is 4 level queries. Red on main: one query per folder (40).
func TestCollectFolderDescendants_QueriesPerLevelNotPerFolder(t *testing.T) {
	t.Parallel()
	w := newFolderWalkWorld(t, 3, 4)
	require.Equal(t, 40, w.folders, "fixture: 1+3+9+27 folders")

	fs := faultstorage.NewFaultyStorage(w.c.storage, nil)
	resp := w.list(t, newACLCoreWithStorage(w.c, fs))
	assert.Equal(t, w.leaves, int(resp.ACLGrantedCount), "every leaf under the folder is listed, at every depth")
	assert.False(t, resp.Truncated, "a tree inside the bounds is not truncated")

	const levels = 4
	calls := listSecretsCalls(fs)
	// The owned-secrets fetch is the only other ListSecrets of this listing.
	assert.LessOrEqual(t, calls, 1+levels, "ListSecrets calls for 40 folders in %d levels: %d", levels, calls)
}

// A storage fault while reading a level fails the listing, typed as a retry answer.
// Red on main: the error was dropped and the folder listed as empty behind a 200.
func TestCollectFolderDescendants_StorageErrorIsReturnedNotSwallowed(t *testing.T) {
	t.Parallel()
	w := newFolderWalkWorld(t, 3, 3)

	// A pass-through run finds how many ListSecrets calls the listing makes; the walk's
	// last level query is the last of them. Fault exactly that one.
	probe := faultstorage.NewFaultyStorage(w.c.storage, nil)
	w.list(t, newACLCoreWithStorage(w.c, probe))
	total := listSecretsCalls(probe)
	require.Greater(t, total, 1, "fixture: the walk must query the tree")

	driverErr := errors.New("driver: bad connection")
	fs := faultstorage.NewFaultyStorage(w.c.storage, &faultstorage.FaultSpec{
		Method: "ListSecrets", NthCall: total, Kind: faultstorage.KindError, Err: driverErr,
	})
	resp, err := newACLCoreWithStorage(w.c, fs).ListSecretsWithSharingInfo(context.Background(), w.aliceID,
		&models.SecretListFilter{Page: 1, PageSize: 1000})
	require.True(t, fs.Fired(), "the fault must hit the tree walk, or this case proves nothing")
	require.Error(t, err, "a failed level read must fail the listing, not list a partial folder")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "a retry answer: 503 / Unavailable on the transports")
	assert.ErrorIs(t, err, driverErr, "the cause stays reachable for the server log")
	assert.NotContains(t, err.Error(), driverErr.Error(), "the client-facing text never repeats the driver error")
	assert.Nil(t, resp)
}

// A tree above the storage cap lists what the cap allows and says it is a floor.
// Red on main: the walk had no cap of its own and no signal.
func TestCollectFolderDescendants_TreeAboveCapReportsTruncation(t *testing.T) {
	t.Parallel()
	w := newFolderWalkWorld(t, 3, 3) // 13 folders, 13 leaves: 26 tree rows
	c := newACLCoreWithStorage(w.c, w.c.storage)
	c.listingMaxRowsOverride = 10

	resp := w.list(t, c)
	assert.True(t, resp.Truncated, "a walk cut by the row cap must say so")
	assert.NotEmpty(t, resp.TruncatedReason)
	assert.Less(t, int(resp.ACLGrantedCount), w.leaves, "the cap really cut the expansion")
	assert.LessOrEqual(t, int(resp.ACLGrantedCount), 10, "no more than the cap's rows are read")

	// Control: the same tree under a cap above its size is complete.
	c.listingMaxRowsOverride = 1000
	full := w.list(t, c)
	assert.False(t, full.Truncated)
	assert.Equal(t, w.leaves, int(full.ACLGrantedCount))
}

// A tree deeper than aclFolderMaxDepth lists down to that depth and no further, and is NOT
// truncated: GET reads through a folder grant only within the same ancestor bound, so a
// leaf below it is not readable and the list omitting it is parity (the list-vs-get
// oracle's deep-chain world depends on this).
func TestCollectFolderDescendants_DeeperThanMaxDepthIsParityNotTruncation(t *testing.T) {
	t.Parallel()
	w := newFolderWalkWorld(t, 1, aclFolderMaxDepth+2) // a chain of 22 folders
	resp := w.list(t, w.c)
	assert.False(t, resp.Truncated, "leaves GET cannot read through the grant are not a cut")
	assert.Equal(t, aclFolderMaxDepth, int(resp.ACLGrantedCount), "one leaf per level, down to the cap")
}
