package services

// secret_service_list_folder_fault_test.go -- FOLDER-LIST-TAILS-1: a storage fault while
// ListSecrets expands a folder ACL grant into its descendants is codes.Unavailable (a
// retry answer, reason storage_unavailable), not Internal and not a short list answered
// OK. The fault is injected with internal/faultstorage on the tree-walk read.

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestSecretService_ListSecrets_FolderWalkFaultIsUnavailable(t *testing.T) {
	r := newSecretTestRig(t)
	driverErr := errors.New("driver: bad connection")

	// User 1 is a member of project 1 (a project-scoped role row) and holds a read ACL on a
	// folder owned by someone else, whose child is the secret the grant must list.
	require.NoError(t, r.db.Create(&models.User{ID: 2, Username: "other", Email: "other@example.com"}).Error)
	require.NoError(t, r.db.Create(&models.UserRole{UserID: 1, RoleID: writerRoleID, ProjectID: 1}).Error)
	folder := &models.SecretNode{Name: "folder", ProjectID: 1, EnvironmentID: 1, Type: "generic", IsSecret: false, Status: "active", OwnerID: 2}
	require.NoError(t, r.db.Create(folder).Error)
	require.NoError(t, r.db.Create(&models.SecretNode{
		Name: "in-folder", ProjectID: 1, EnvironmentID: 1, ParentID: &folder.ID, Type: "password", IsSecret: true, Status: "active", OwnerID: 2,
	}).Error)
	require.NoError(t, r.db.Create(&models.SecretACL{SecretID: folder.ID, UserID: 1, Permissions: `["secrets.read"]`, GrantedBy: 2}).Error)

	ctx := authCtx(1, "owner")
	probe := faultstorage.NewFaultyStorage(store.NewLocalStorage(r.db), nil)
	resp, err := NewSecretService(core.NewKeyorixCore(probe)).ListSecrets(ctx, &pb.ListSecretsRequest{})
	require.NoError(t, err)
	// The project role lists the project's scope too (a human gRPC list is the HTTP list,
	// #5288), so the folder is listed beside the secret the grant reaches.
	names := make([]string, 0, len(resp.GetSecrets()))
	for _, s := range resp.GetSecrets() {
		names = append(names, s.GetName())
	}
	require.Contains(t, names, "in-folder", "control: the grantee lists the folder's secret")
	total := 0
	for _, call := range probe.Calls() {
		if call.Method == "ListSecrets" {
			total++
		}
	}
	require.Greater(t, total, 1, "fixture: the walk must query the tree")

	// The tree walk is the last ListSecrets of the listing: fault exactly that one.
	fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(r.db), &faultstorage.FaultSpec{
		Method: "ListSecrets", NthCall: total, Kind: faultstorage.KindError, Err: driverErr,
	})
	_, err = NewSecretService(core.NewKeyorixCore(fs)).ListSecrets(ctx, &pb.ListSecretsRequest{})
	require.True(t, fs.Fired(), "the fault must hit the tree walk, or this case proves nothing")
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.NotContains(t, status.Convert(err).Message(), driverErr.Error(), "the driver error stays in the server log")
}
