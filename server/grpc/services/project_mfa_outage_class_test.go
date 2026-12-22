// project_mfa_outage_class_test.go — #5787, gRPC twin of the HTTP gate test: a
// GetProject storage fault behind enforceProjectMFA is Unavailable (the 503
// storage_unavailable twin), never PermissionDenied "requires multi-factor
// authentication", and its message repeats nothing of the cause. A project that
// really requires MFA keeps today's PermissionDenied text (positive control).
package services

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
)

func TestEnforceProjectMFA_StorageFaultIsUnavailable(t *testing.T) {
	r := newMFAAggregateTestRig(t)
	fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(r.db), &faultstorage.FaultSpec{
		Method: "GetProject", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New(`dial tcp 10.9.8.7:5432: connection reset by peer (postgres://kx:s3cret@db/kx) SELECT * FROM "projects"`),
	})
	actor := &interceptors.UserContext{UserID: 1, SessionAuth: true, MFAEnabled: false}

	err := enforceProjectMFA(context.Background(), core.NewKeyorixCore(fs), actor, 1)
	require.True(t, fs.Fired(), "precondition: the MFA lookup must hit the injected fault")
	require.Error(t, err, "access stays refused when the MFA policy cannot be read")
	assert.Equal(t, codes.Unavailable, status.Code(err))
	msg := status.Convert(err).Message()
	assert.Equal(t, core.StorageReadUnavailableMessage, msg)
	for _, leak := range []string{"multi-factor", "10.9.8.7", "postgres://", "SELECT", "projects"} {
		assert.NotContains(t, msg, leak)
	}

	err = enforceProjectMFA(context.Background(), core.NewKeyorixCore(store.NewLocalStorage(r.db)), actor, 1)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "control: a project that really requires MFA")
	assert.Equal(t, "this project requires multi-factor authentication; sign in with a second factor (enrol one first if you have none) to access it",
		status.Convert(err).Message())
}
