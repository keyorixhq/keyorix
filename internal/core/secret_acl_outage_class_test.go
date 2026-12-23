// secret_acl_outage_class_test.go — #5788: a GetSecretACL storage fault is an
// ErrStorageReadUnavailable that IsAuthorizeTransient recognises, so the HTTP gate
// answers 503 and gRPC Unavailable instead of 403 / PermissionDenied ("you have no
// grant"). Access stays refused, the error text names no row, DSN or SQL, and a
// member with no grant still gets the plain, non-transient denial (positive control).
package core

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretACLReadFault_IsOutageClass(t *testing.T) {
	ctx := context.Background()
	c, db := newACLCore(t)
	sid := mkACLSecret(t, db, "acl-outage-class")
	// Generic on purpose: no driver/net type IsAuthorizeTransient could match on its own.
	injected := errors.New(`storage fault: postgres://kx:s3cret@db/kx SELECT * FROM "secret_acls" WHERE secret_id = 7`)

	arm := func() (*KeyorixCore, *faultstorage.FaultyStorage) {
		faulty := faultstorage.NewFaultyStorage(c.storage, &faultstorage.FaultSpec{
			Method: "GetSecretACL", NthCall: 1, Kind: faultstorage.KindError, Err: injected,
		})
		return newACLCoreWithStorage(c, faulty), faulty
	}

	c2, faulty := arm()
	ok, err := c2.AuthorizeSecret(ctx, 55, sid, "secrets.read")
	require.True(t, faulty.Fired(), "the GetSecretACL fault must have fired, or this case proves nothing")
	require.Error(t, err)
	assert.False(t, ok, "an outage must never grant")
	assert.True(t, IsStorageReadUnavailable(err), "a GetSecretACL fault must be classified a storage read fault")
	assert.True(t, IsAuthorizeTransient(ctx, err), "the gates must answer 503 / Unavailable, not 403 / PermissionDenied")
	assert.Equal(t, StorageReadUnavailableMessage, err.Error(), "the error text must repeat nothing of the cause")
	assert.ErrorIs(t, err, injected, "the cause stays reachable for the server log")

	c2, faulty = arm()
	_, err = c2.HasSecretACL(ctx, 55, sid, "secrets.read")
	require.True(t, faulty.Fired())
	assert.True(t, IsAuthorizeTransient(ctx, err))

	// Control: no fault, member without a grant: a plain denial, not an outage.
	ok, err = c.AuthorizeSecret(ctx, 55, sid, "secrets.read")
	require.NoError(t, err)
	assert.False(t, ok)
}
